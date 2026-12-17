//! The program's own connections: they leave over the computer's real network, never back into the tunnel.
//!
//! While the tunnel is on, the computer's traffic goes into it; the connections this program makes to carry that
//! traffic must not. On Linux each socket carries the tunnel's mark, which the routing rules send past the tunnel
//! (`system::linux`); on Windows each socket is bound to the network interface of the computer's default route
//! (`set_way_out`), looked for anew when the network changes (`system::moved`).

use socket2::SockRef;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

/// The mark of the program's own sockets, and the routing table of the tunnel (Linux).
#[cfg(target_os = "linux")]
pub const MARK: u32 = 0x7475;

#[cfg(windows)]
static WAY_OUT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// The interface the program's own sockets leave by (Windows): the one of the computer's default route.
#[cfg(windows)]
pub fn set_way_out(index: u32) {
    WAY_OUT.store(index, std::sync::atomic::Ordering::Relaxed);
}

/// The interface the program's own sockets leave by now: 0 for none, as on Linux.
pub fn way_out() -> u32 {
    #[cfg(windows)]
    {
        WAY_OUT.load(std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(not(windows))]
    {
        0
    }
}

fn leave_outside(socket: SockRef<'_>, v6: bool) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = v6;
        // Without the right to mark (not root), the socket is an ordinary one: there is no tunnel to avoid.
        match socket.set_mark(MARK) {
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => Ok(()),
            other => other,
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, setsockopt};
        let index = way_out();
        if index == 0 {
            return Ok(());
        }
        // IPv4 takes the index in network byte order, IPv6 in the host's.
        let (level, name, value) = if v6 { (IPPROTO_IPV6, IPV6_UNICAST_IF, index) } else { (IPPROTO_IP, IP_UNICAST_IF, index.to_be()) };
        let done = unsafe { setsockopt(socket.as_raw_socket() as _, level, name, &value as *const u32 as *const u8, 4) };
        if done != 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (socket, v6);
        Ok(())
    }
}

/// A TCP connection over the real network; tried again once if the network changed under it.
pub async fn tcp(to: SocketAddr) -> io::Result<TcpStream> {
    let used = way_out();
    match tcp_once(to).await {
        Err(e) if crate::system::moved(used, &e) => tcp_once(to).await,
        other => other,
    }
}

async fn tcp_once(to: SocketAddr) -> io::Result<TcpStream> {
    let socket = if to.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    leave_outside(SockRef::from(&socket), to.is_ipv6())?;
    socket.set_nodelay(true)?;
    let stream = tokio::time::timeout(Duration::from_secs(10), socket.connect(to)).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    Ok(stream)
}

/// A UDP socket over the real network, sending to one address; made again once if the network changed under it.
pub async fn udp(to: SocketAddr) -> io::Result<UdpSocket> {
    let used = way_out();
    match udp_once(to).await {
        Err(e) if crate::system::moved(used, &e) => udp_once(to).await,
        other => other,
    }
}

async fn udp_once(to: SocketAddr) -> io::Result<UdpSocket> {
    let any: SocketAddr = if to.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let socket = socket2::Socket::new(socket2::Domain::for_address(to), socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    leave_outside(SockRef::from(&socket), to.is_ipv6())?;
    socket.set_nonblocking(true)?;
    socket.bind(&any.into())?;
    let socket = UdpSocket::from_std(socket.into())?;
    socket.connect(to).await?;
    Ok(socket)
}

/// The address this computer reaches the internet from, as its own network sees it (no packet is sent).
pub fn local_address() -> Option<std::net::IpAddr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("1.1.1.1:53").ok()?;
    socket.local_addr().ok().map(|a| a.ip())
}
