//! The server: an HTTPS server that carries the traffic of whoever holds its link.
//!
//! A client with the link's token opens HTTP/2 streams (`remote`): `/t` and `/u` reach the address in `x-to` over
//! TCP or UDP, `/d` asks the server's resolver. Anyone else, a prober as much as a browser, gets what an ordinary web
//! server gives a stranger: a 404 page. The server's own connections out are cut like a client's (`desync`): a server
//! in a filtered country meets the same filter.

use crate::desync;
use crate::h2io::{self, H2Stream};
use crate::state::ServerSettings;
use crate::{doh::Doh, dns, net, stats, tls};
use bytes::Bytes;
use h2::server::SendResponse;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

const NOT_FOUND: &str = "<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n";

struct Shared {
    token: String,
    /// Where a client's connection to the server's own address goes: the server itself.
    own: Vec<IpAddr>,
    doh: Doh,
    cache: dns::Cache,
}

/// The listening socket, IPv6 and IPv4 together when the system has IPv6.
pub fn listen(port: u16) -> io::Result<TcpListener> {
    let both = || -> io::Result<std::net::TcpListener> {
        let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None)?;
        socket.set_only_v6(false)?;
        socket.set_reuse_address(true)?;
        socket.bind(&SocketAddr::new(IpAddr::from([0u16; 8]), port).into())?;
        socket.listen(1024)?;
        Ok(socket.into())
    };
    let listener = match both() {
        Ok(listener) => listener,
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => return Err(e),
        Err(_) => std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))?,
    };
    listener.set_nonblocking(true)?;
    TcpListener::from_std(listener)
}

pub async fn serve(settings: ServerSettings) -> io::Result<()> {
    let config = tls::server(settings.certificate.clone(), settings.key.clone()).map_err(io::Error::other)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let mut own = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    match settings.address.parse::<IpAddr>() {
        Ok(ip) => own.push(ip),
        Err(_) => own.extend(tokio::net::lookup_host((settings.address.as_str(), 0)).await.into_iter().flatten().map(|a| a.ip())),
    }
    own.extend(net::local_address());
    let shared = Arc::new(Shared { token: settings.token.clone(), own, doh: Doh::default(), cache: dns::Cache::default() });
    let listener = listen(settings.port)?;
    crate::say(&format!("the server listens on port {}", settings.port));
    let _counts = stats::Writer::start(crate::system::Service::Server);
    loop {
        let (tcp, from) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                crate::say(&format!("accept: {e}"));
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        let (acceptor, shared) = (acceptor.clone(), shared.clone());
        tokio::spawn(async move {
            if let Err(e) = connection(tcp, acceptor, shared).await
                && e.kind() != io::ErrorKind::UnexpectedEof {
                    crate::say(&format!("{from}: {e}"));
                }
        });
    }
}

async fn connection(tcp: tokio::net::TcpStream, acceptor: tokio_rustls::TlsAcceptor, shared: Arc<Shared>) -> io::Result<()> {
    let mut tls = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
        let page = format!("HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{NOT_FOUND}", NOT_FOUND.len());
        let _ = tokio::time::timeout(Duration::from_secs(5), tokio::io::AsyncReadExt::read(&mut tls, &mut [0; 4096])).await;
        tls.write_all(page.as_bytes()).await?;
        return tls.shutdown().await;
    }
    let mut h2 = h2::server::Builder::new().initial_window_size(4 << 20).initial_connection_window_size(16 << 20).handshake(tls).await.map_err(io::Error::other)?;
    while let Some(request) = h2.accept().await {
        let (request, respond) = request.map_err(io::Error::other)?;
        let shared = shared.clone();
        let target = request.headers().get("x-to").and_then(|v| v.to_str().ok()).map(|v| format!("{} {v}", request.uri().path())).unwrap_or_default();
        tokio::spawn(async move {
            if let Err(e) = request_of(request, respond, shared).await
                && e.kind() != io::ErrorKind::UnexpectedEof
                && e.kind() != io::ErrorKind::BrokenPipe
            {
                crate::say(&format!("stream {target}: {e}"));
            }
        });
    }
    Ok(())
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn answer(respond: &mut SendResponse<Bytes>, status: u16, end: bool) -> io::Result<h2::SendStream<Bytes>> {
    let response = http::Response::builder().status(status).header("server", "nginx").body(()).unwrap();
    respond.send_response(response, end).map_err(io::Error::other)
}

async fn request_of(request: http::Request<h2::RecvStream>, mut respond: SendResponse<Bytes>, shared: Arc<Shared>) -> io::Result<()> {
    let token = request.headers().get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    if !same(token.as_bytes(), shared.token.as_bytes()) {
        let mut body = answer(&mut respond, 404, false)?;
        return body.send_data(Bytes::from_static(NOT_FOUND.as_bytes()), true).map_err(io::Error::other);
    }
    let to = request.headers().get("x-to").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<SocketAddr>().ok());
    let path = request.uri().path().to_string();
    let receive = request.into_body();
    match (path.as_str(), to) {
        ("/d", _) => {
            let query = h2io::read_body(receive, 4096).await?;
            let got = dns::answer(&shared.cache, &query, |q| shared.doh.ask(q)).await;
            let mut body = answer(&mut respond, 200, false)?;
            body.send_data(Bytes::from(got.unwrap_or_default()), true).map_err(io::Error::other)
        }
        ("/t", Some(to)) => {
            let to = if shared.own.contains(&to.ip()) { SocketAddr::new(Ipv4Addr::LOCALHOST.into(), to.port()) } else { to };
            let target = match net::tcp(to).await {
                Ok(target) => target,
                Err(e) => {
                    answer(&mut respond, 502, true)?;
                    return Err(io::Error::new(e.kind(), format!("{to}: {e}")));
                }
            };
            let send = answer(&mut respond, 200, false)?;
            let mut stream = stats::Counted::new(H2Stream::new(send, receive));
            let _ = desync::carry(&mut stream, target, to).await;
            Ok(())
        }
        ("/u", Some(to)) => {
            let socket = net::udp(to).await?;
            let send = answer(&mut respond, 200, false)?;
            let stream = stats::Counted::new(H2Stream::new(send, receive));
            relay_datagrams(stream, socket).await
        }
        _ => {
            answer(&mut respond, 400, true)?;
            Ok(())
        }
    }
}

/// Datagrams between a stream and a UDP socket, until either side ends or a minute passes without one.
pub async fn relay_datagrams<S: tokio::io::AsyncRead + tokio::io::AsyncWrite>(stream: S, socket: tokio::net::UdpSocket) -> io::Result<()> {
    let (mut from_stream, mut to_stream) = tokio::io::split(stream);
    let mut datagram = Vec::new();
    let mut buf = vec![0; 65535];
    loop {
        tokio::select! {
            got = tokio::time::timeout(Duration::from_secs(60), h2io::read_datagram(&mut from_stream, &mut datagram)) => {
                match got { Ok(Ok(())) => { socket.send(&datagram).await?; } _ => break }
            }
            got = socket.recv(&mut buf) => {
                let n = got?;
                h2io::write_datagram(&mut to_stream, &buf[..n]).await?;
            }
        }
    }
    let _ = to_stream.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::Remote;
    use tokio::io::AsyncReadExt;

    /// A server on a free local port, and the link to it.
    async fn local_server() -> crate::link::Link {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let settings = ServerSettings::new("127.0.0.1".into(), port).unwrap();
        let link = settings.link();
        tokio::spawn(serve(settings));
        tokio::time::sleep(Duration::from_millis(200)).await;
        link
    }

    #[tokio::test]
    async fn a_client_with_the_link_reaches_through_the_server() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = echo.accept().await.unwrap();
            let mut buf = [0; 64];
            let n = socket.read(&mut buf).await.unwrap();
            socket.write_all(&buf[..n]).await.unwrap();
        });
        let remote = Remote::new(local_server().await).await.unwrap();
        let mut stream = remote.open("/t", to).await.unwrap();
        stream.write_all(b"through").await.unwrap();
        let mut got = [0; 7];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"through");
    }

    #[tokio::test]
    async fn a_wrong_token_gets_an_ordinary_404() {
        let mut link = local_server().await;
        link.token = "wrong".into();
        let remote = Remote::new(link).await.unwrap();
        let mut stream = remote.open("/t", "127.0.0.1:9".parse().unwrap()).await.unwrap();
        let error = stream.read(&mut [0; 8]).await.unwrap_err();
        assert!(error.to_string().contains("404"), "{error}");
    }

    #[tokio::test]
    async fn a_certificate_other_than_the_pinned_one_is_refused() {
        let mut link = local_server().await;
        link.pin = [0; 32];
        let remote = Remote::new(link).await.unwrap();
        assert!(remote.open("/t", "127.0.0.1:9".parse().unwrap()).await.is_err());
    }
}
