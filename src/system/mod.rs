//! What differs between Linux and Windows: the tunnel's network interface, the routes and DNS that send the
//! computer's traffic into it, the background services, the firewall and where things are kept. Each system's module
//! gives the same names; nothing outside this folder asks which system it runs on.

use std::net::Ipv4Addr;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;

/// The name of the tunnel's interface and of its folders.
pub const NAME: &str = "tunnel";
/// The services. Not `tunnel` alone: Windows has a driver of that name (Microsoft Tunnel Miniport Adapter).
pub const CLIENT: &str = "tunnel-client";
pub const SERVER: &str = "tunnel-server";

/// The tunnel's own address, and the address of its DNS: a range set apart for tests, used by no site.
pub const ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
pub const DNS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
pub const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 252);
pub const MTU: u16 = 1500;

/// The two services: the client (the computer's traffic) and the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    Client,
    Server,
}

impl Service {
    pub fn name(self) -> &'static str {
        match self {
            Service::Client => CLIENT,
            Service::Server => SERVER,
        }
    }
}
