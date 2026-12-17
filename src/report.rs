//! `tunnel report`: one file that tells why the tunnel does not work on a computer, to be sent to whoever helps.
//!
//! It holds the program and the system, what is on, a few checks made now over the computer's own connection (DNS
//! over HTTPS; a site the filter blocks and a state site, each opened whole and cut; the server of the link), the
//! network's routes and DNS settings, and the services' last log lines. It holds no key, token or password: of the
//! link only the server's address.

use crate::desync::Desync;
use crate::state::{self, ServerSettings};
use crate::system::{self, Service};
use crate::{dns, doh::Doh, log, net, remote::Remote, tls};
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const FILE: &str = "tunnel-report.txt";

/// Writes the report in the current folder (or the tunnel's own, when that one cannot be written) and says where.
pub fn write() -> io::Result<PathBuf> {
    // The checks' own retries would print to the terminal; what they find is in the file.
    log::quiet();
    let mut out = String::new();
    let _ = writeln!(out, "tunnel report, {}\nprogram: tunnel {}\nsystem: {}\n", log::now(), env!("CARGO_PKG_VERSION"), system::describe());
    let _ = writeln!(out, "== what is on");
    let mode = match state::mode() {
        Some(state::Mode::Dpi) => "dpi",
        Some(state::Mode::On) => "on",
        None => "never turned on",
    };
    let _ = writeln!(out, "client: {} (mode {mode})", if system::running(Service::Client) { "running" } else { "stopped" });
    if let Some(link) = state::link() {
        let _ = writeln!(out, "the link's server: {} (says it visits {})", link.place(), link.sni);
    }
    let _ = writeln!(out, "server: {}", if system::running(Service::Server) { "running" } else { "stopped" });
    if let Some(settings) = ServerSettings::load() {
        let _ = writeln!(out, "server settings: port {}, address {}", settings.port, settings.address);
    }
    let _ = writeln!(out, "\n== checks now, over this computer's own connection");
    let checks = tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(checks());
    out.push_str(&checks);
    let _ = writeln!(out, "\n== network\n{}", system::network_state());
    for service in [Service::Client, Service::Server] {
        let _ = writeln!(out, "\n== log of {} (last lines)\n{}", service.name(), log::tail(&system::log_path(service), 200));
    }
    let path = std::env::current_dir().map(|d| system::report_folder(d).join(FILE)).unwrap_or_else(|_| system::folder().join(FILE));
    let path = match std::fs::write(&path, &out) {
        Ok(()) => path,
        Err(_) => {
            std::fs::create_dir_all(system::folder())?;
            let path = system::folder().join(FILE);
            std::fs::write(&path, &out)?;
            path
        }
    };
    system::give_to_user(&path);
    Ok(path)
}

async fn checks() -> String {
    let mut out = String::new();
    let doh = Doh::default();
    let started = Instant::now();
    match doh.check().await {
        Ok(resolver) => _ = writeln!(out, "dns over https: works ({resolver}, {} ms)", started.elapsed().as_millis()),
        Err(e) => _ = writeln!(out, "dns over https: does not work ({e})"),
    }
    for (name, what) in [("discord.com", "a site the filter blocks"), ("www.turkiye.gov.tr", "a state site")] {
        let ip = match doh.ask(dns::ask(name, dns::A)).await.map(|a| dns::addresses(&a)) {
            Ok(found) if !found.is_empty() => IpAddr::V4(found[0]),
            _ => {
                let _ = writeln!(out, "{name} ({what}): no address");
                continue;
            }
        };
        let whole = opens(ip, name, false).await;
        let cut = opens(ip, name, true).await;
        let _ = writeln!(out, "{name} ({what}, {ip}): whole {whole}; cut {cut}");
    }
    if let Some(link) = state::link() {
        let checked = async { Remote::new(link).await?.check().await };
        match checked.await {
            Ok(()) => _ = writeln!(out, "the link's server: answers and takes the link"),
            Err(e) => _ = writeln!(out, "the link's server: {e}"),
        }
    }
    out
}

/// Whether a TLS connection to a site opens, its first message whole or cut, and in how long.
async fn opens(ip: IpAddr, name: &'static str, cut: bool) -> String {
    let started = Instant::now();
    let attempt = async {
        let tcp = net::tcp(SocketAddr::new(ip, 443)).await?;
        let connector = tokio_rustls::TlsConnector::from(tls::public());
        let server = rustls::pki_types::ServerName::try_from(name).map_err(io::Error::other)?;
        if cut {
            connector.connect(server, Desync::new(tcp)).await.map(drop)
        } else {
            connector.connect(server, tcp).await.map(drop)
        }
    };
    match tokio::time::timeout(Duration::from_secs(8), attempt).await {
        Ok(Ok(())) => format!("opens ({} ms)", started.elapsed().as_millis()),
        Ok(Err(e)) => format!("fails ({e})"),
        Err(_) => "no answer in 8 s".to_string(),
    }
}
