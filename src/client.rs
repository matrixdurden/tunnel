//! The client: the computer's traffic comes into the tunnel's network interface, and the client carries each
//! connection on, straight out past the filter (`dpi`) or through the server (`on`).
//!
//! The interface gives IP packets; a TCP/IP stack in the program (`ipstack`) turns them back into the computer's TCP
//! connections and UDP flows, each with the address it was going to. DNS questions, to whatever resolver they were
//! sent, are answered by the tunnel (`dns`). In `dpi` mode QUIC (UDP to port 443) is refused, so that browsers open
//! sites over TCP, where the first message can be cut.

use crate::desync;
use crate::h2io;
use crate::state::{self, Mode};
use crate::{dns, doh::Doh, net, remote::Remote, stats, system};
use ipstack::{IpStackStream, TcpConfig};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

enum Way {
    Direct(Doh),
    Server(Remote),
}

struct Client {
    way: Way,
    cache: dns::Cache,
}

impl Client {
    async fn ask(&self, query: &[u8]) -> Option<Vec<u8>> {
        match &self.way {
            Way::Direct(doh) => dns::answer(&self.cache, query, |q| doh.ask(q)).await,
            Way::Server(remote) => dns::answer(&self.cache, query, |q| remote.ask(q)).await,
        }
    }
}

/// Runs the client until `stop` ends; the computer's network is as it was before when this returns, however it
/// returns.
pub async fn run(mode: Mode, stop: impl Future<Output = ()>) -> io::Result<()> {
    let way = match mode {
        Mode::Dpi => Way::Direct(Doh::default()),
        Mode::On => {
            let link = state::link().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no link saved"))?;
            // When the computer has just started the network may not be there yet: the server is tried for a minute
            // and a half before giving up.
            let mut tries = 0;
            loop {
                let reached = async {
                    let remote = Remote::new(link.clone()).await?;
                    remote.check().await?;
                    Ok::<_, io::Error>(remote)
                };
                match reached.await {
                    Ok(remote) => break Way::Server(remote),
                    Err(e) if tries >= 30 => return Err(io::Error::new(e.kind(), format!("the server: {e}"))),
                    Err(_) => tries += 1,
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    };
    let client = Arc::new(Client { way, cache: dns::Cache::default() });
    let device = system::tunnel_device()?;
    let _network = system::Network::take()?;
    let mut config = ipstack::IpStackConfig::default();
    config.mtu(system::MTU).map_err(io::Error::other)?;
    config.udp_timeout(Duration::from_secs(60));
    let mut tcp = TcpConfig::default();
    tcp.timeout = Duration::from_secs(3600);
    config.with_tcp_config(tcp);
    let mut stack = ipstack::IpStack::new(config, device);
    let _ready = state::Ready::mark()?;
    let _counts = stats::Writer::start(system::Service::Client);
    crate::say(match mode {
        Mode::Dpi => "on: dpi",
        Mode::On => "on: through the server",
    });
    tokio::pin!(stop);
    loop {
        let stream = tokio::select! {
            _ = &mut stop => break,
            accepted = stack.accept() => accepted.map_err(io::Error::other)?,
        };
        let client = client.clone();
        match stream {
            IpStackStream::Tcp(tcp) => {
                tokio::spawn(async move {
                    let to = tcp.peer_addr();
                    // What ends a connection the other way than the two sides closing it is worth a line.
                    if let Err(e) = carry_tcp(&client, tcp, to).await
                        && !matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionAborted)
                    {
                        crate::say(&format!("{to}: {e}"));
                    }
                });
            }
            IpStackStream::Udp(udp) => {
                tokio::spawn(async move {
                    let _ = carry_udp(&client, udp, mode).await;
                });
            }
            _ => {}
        }
    }
    crate::say("off");
    Ok(())
}

/// Whether the tunnel carries traffic to an address: IPv4 to a host. IPv6 reaches the interface only as what a
/// computer says to its own network (multicast announcements), as does IPv4 multicast and broadcast.
fn carried(to: SocketAddr) -> bool {
    match to.ip() {
        std::net::IpAddr::V4(ip) => !ip.is_multicast() && !ip.is_broadcast(),
        std::net::IpAddr::V6(_) => false,
    }
}

async fn carry_tcp(client: &Client, tcp: ipstack::IpStackTcpStream, to: SocketAddr) -> io::Result<()> {
    if !carried(to) {
        return Ok(());
    }
    let mut tcp = stats::Counted::new(tcp);
    if to.port() == 53 {
        // DNS over TCP: each message after its length.
        loop {
            let len = tcp.read_u16().await? as usize;
            let mut query = vec![0; len];
            tcp.read_exact(&mut query).await?;
            let Some(answer) = client.ask(&query).await else { return Ok(()) };
            tcp.write_all(&(answer.len() as u16).to_be_bytes()).await?;
            tcp.write_all(&answer).await?;
        }
    }
    match &client.way {
        Way::Direct(_) => {
            let target = net::tcp(to).await.map_err(|e| io::Error::new(e.kind(), format!("cannot connect: {e}")))?;
            desync::carry(&mut tcp, target, to).await?
        }
        Way::Server(remote) => {
            let mut out = remote.open("/t", to).await?;
            tokio::io::copy_bidirectional(&mut tcp, &mut out).await?;
        }
    }
    Ok(())
}

async fn carry_udp(client: &Client, udp: ipstack::IpStackUdpStream, mode: Mode) -> io::Result<()> {
    let to = udp.peer_addr();
    let mut udp = stats::Counted::new(udp);
    let mut buf = vec![0; 65535];
    if to.port() == 53 {
        loop {
            let n = udp.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            if let Some(answer) = client.ask(&buf[..n]).await {
                udp.write_all(&answer).await?;
            }
        }
    }
    if mode == Mode::Dpi && to.port() == 443 {
        return Ok(());
    }
    if !carried(to) {
        return Ok(());
    }
    match &client.way {
        Way::Direct(_) => {
            let socket = net::udp(to).await?;
            let mut back = vec![0; 65535];
            loop {
                tokio::select! {
                    got = udp.read(&mut buf) => {
                        let n = got?;
                        if n > 0 { socket.send(&buf[..n]).await?; }
                    }
                    got = socket.recv(&mut back) => {
                        let n = got?;
                        udp.write_all(&back[..n]).await?;
                    }
                }
            }
        }
        Way::Server(remote) => {
            let mut stream = remote.open("/u", to).await?;
            // The first datagram goes before the relay starts, so the server's socket opens with something to send.
            let n = udp.read(&mut buf).await?;
            h2io::write_datagram(&mut stream, &buf[..n]).await?;
            relay_stack(udp, stream).await
        }
    }
}

/// Datagrams between the stack and a stream to the server, until either ends.
async fn relay_stack<U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(mut udp: U, stream: h2io::H2Stream) -> io::Result<()> {
    let (mut from_server, mut to_server) = tokio::io::split(stream);
    let mut buf = vec![0; 65535];
    let mut datagram = Vec::new();
    loop {
        tokio::select! {
            got = udp.read(&mut buf) => {
                let n = got?;
                if n > 0 { h2io::write_datagram(&mut to_server, &buf[..n]).await?; }
            }
            got = h2io::read_datagram(&mut from_server, &mut datagram) => {
                got?;
                udp.write_all(&datagram).await?;
            }
        }
    }
}

