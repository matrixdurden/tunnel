//! `tunnel update`: the latest release from GitHub, checked against its checksum, put in place of the installed
//! program; the services that were running start again on it.

use crate::system::{self, Service};
use crate::{h2io, net, tls};
use std::io;
use std::time::Duration;

/// `https://github.com/<owner>/<name>`.
const REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");

/// The release file of this system.
fn asset() -> &'static str {
    if cfg!(windows) {
        "tunnel-windows-x86_64.exe"
    } else if cfg!(target_arch = "aarch64") {
        "tunnel-linux-aarch64"
    } else {
        "tunnel-linux-x86_64"
    }
}

/// A version as three numbers, to tell which is newer.
fn numbers(version: &str) -> Option<(u32, u32, u32)> {
    let mut parts = version.trim().trim_start_matches('v').split('.').map(|p| p.parse::<u32>().ok());
    Some((parts.next()??, parts.next()??, parts.next()??))
}

/// One HTTPS GET over HTTP/2: the status, the place it sends to (a redirect), and the body.
async fn get(url: &str) -> io::Result<(u16, Option<String>, Vec<u8>)> {
    let uri: http::Uri = url.parse().map_err(io::Error::other)?;
    let host = uri.host().ok_or_else(|| io::Error::other(format!("no host in {url}")))?.to_string();
    let address = tokio::net::lookup_host((host.as_str(), 443)).await?.find(|a| a.is_ipv4()).ok_or_else(|| io::Error::other(format!("{host} has no address")))?;
    let tcp = net::tcp(address).await?;
    let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(io::Error::other)?;
    let tls = tokio_rustls::TlsConnector::from(tls::public()).connect(name, tcp).await?;
    let (send, connection) = h2::client::handshake(tls).await.map_err(io::Error::other)?;
    tokio::spawn(connection);
    let mut send = send.ready().await.map_err(io::Error::other)?;
    let request = http::Request::get(url).header("user-agent", format!("tunnel/{}", env!("CARGO_PKG_VERSION"))).body(()).unwrap();
    let (answer, _) = send.send_request(request, true).map_err(io::Error::other)?;
    let answer = answer.await.map_err(io::Error::other)?;
    let status = answer.status().as_u16();
    let location = answer.headers().get("location").and_then(|v| v.to_str().ok()).map(str::to_string);
    let body = h2io::read_body(answer.into_body(), 64 << 20).await?;
    Ok((status, location, body))
}

/// A file from a URL, following GitHub's redirects.
async fn fetch(url: &str) -> io::Result<Vec<u8>> {
    let mut url = url.to_string();
    for _ in 0..6 {
        let (status, location, body) = get(&url).await?;
        match (status, location) {
            (200, _) => return Ok(body),
            (300..400, Some(next)) => url = next,
            (status, _) => return Err(io::Error::other(format!("{url} answered {status}"))),
        }
    }
    Err(io::Error::other("too many redirects"))
}

/// The latest release's version, from where GitHub sends `releases/latest`.
pub async fn latest() -> io::Result<String> {
    let (_, location, _) = get(&format!("{REPOSITORY}/releases/latest")).await?;
    let tag = location.as_deref().and_then(|l| l.rsplit('/').next()).ok_or_else(|| io::Error::other("GitHub does not say which release is the latest"))?;
    Ok(tag.trim_start_matches('v').to_string())
}

/// Whether `latest` is newer than this program.
pub fn newer(latest: &str) -> bool {
    matches!((numbers(latest), numbers(env!("CARGO_PKG_VERSION"))), (Some(a), Some(b)) if a > b)
}

async fn download() -> io::Result<(String, Vec<u8>)> {
    let version = latest().await?;
    let base = format!("{REPOSITORY}/releases/download/v{version}");
    let program = fetch(&format!("{base}/{}", asset())).await?;
    let sums = String::from_utf8_lossy(&fetch(&format!("{base}/checksums.txt")).await?).into_owned();
    let want = sums.lines().find(|l| l.ends_with(&format!(" {}", asset()))).and_then(|l| l.split_whitespace().next()).unwrap_or("");
    let got: String = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &program).as_ref().iter().map(|b| format!("{b:02x}")).collect();
    if want != got {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "the download does not match its checksum; nothing has changed"));
    }
    Ok((version, program))
}

pub fn run() -> io::Result<()> {
    crate::privileged()?;
    system::own_connections_outside();
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    let version = runtime.block_on(async { tokio::time::timeout(Duration::from_secs(20), latest()).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))? })?;
    let current = env!("CARGO_PKG_VERSION");
    if !newer(&version) {
        println!("tunnel {current} is the latest");
        return Ok(());
    }
    println!("downloading tunnel {version}");
    let (version, program) = runtime.block_on(async { tokio::time::timeout(Duration::from_secs(300), download()).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))? })?;
    let running: Vec<Service> = [Service::Client, Service::Server].into_iter().filter(|s| system::running(*s)).collect();
    for service in &running {
        system::stop(*service)?;
    }
    system::replace_program(&program)?;
    for service in &running {
        system::start(*service)?;
    }
    println!("tunnel updated: {current} to {version}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_as_numbers() {
        assert_eq!(numbers("v0.1.10"), Some((0, 1, 10)));
        assert!(numbers("0.1.10") > numbers("0.1.9"));
        assert!(!newer("0.0.1"));
        assert!(newer("99.0.0"));
    }
}
