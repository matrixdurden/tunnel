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

/// One HTTPS GET: the status, the place it sends to (a redirect), and the body. Over HTTP/2, or HTTP/1.1 when that is
/// what the other side speaks (a network that opens HTTPS to look in may).
async fn get(url: &str) -> io::Result<(u16, Option<String>, Vec<u8>)> {
    let uri: http::Uri = url.parse().map_err(io::Error::other)?;
    let host = uri.host().ok_or_else(|| io::Error::other(format!("no host in {url}")))?.to_string();
    let address = tokio::net::lookup_host((host.as_str(), 443)).await?.find(|a| a.is_ipv4()).ok_or_else(|| io::Error::other(format!("{host} has no address")))?;
    let tcp = net::tcp(address).await?;
    let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(io::Error::other)?;
    let tls = tokio_rustls::TlsConnector::from(tls::public_any()).connect(name, tcp).await?;
    let agent = format!("tunnel/{}", env!("CARGO_PKG_VERSION"));
    if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
        let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        return get_http1(tls, &host, path, &agent).await;
    }
    let (send, connection) = h2::client::handshake(tls).await.map_err(io::Error::other)?;
    tokio::spawn(connection);
    let mut send = send.ready().await.map_err(io::Error::other)?;
    let request = http::Request::get(url).header("user-agent", agent).body(()).unwrap();
    let (answer, _) = send.send_request(request, true).map_err(io::Error::other)?;
    let answer = answer.await.map_err(io::Error::other)?;
    let status = answer.status().as_u16();
    let location = answer.headers().get("location").and_then(|v| v.to_str().ok()).map(str::to_string);
    let body = h2io::read_body(answer.into_body(), 64 << 20).await?;
    Ok((status, location, body))
}

/// The same over HTTP/1.1: one request, read until the other side closes.
async fn get_http1<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(mut tls: S, host: &str, path: &str, agent: &str) -> io::Result<(u16, Option<String>, Vec<u8>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tls.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\nAccept: */*\r\nConnection: close\r\n\r\n").as_bytes()).await?;
    let mut all = Vec::new();
    match tls.read_to_end(&mut all).await {
        Ok(_) => {}
        // Many servers close without TLS's goodbye; what came is whole when its length says so.
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !all.is_empty() => {}
        Err(e) => return Err(e),
    }
    http1_answer(&all)
}

/// A whole HTTP/1.1 answer: its status, `location` and body (chunked or not).
fn http1_answer(all: &[u8]) -> io::Result<(u16, Option<String>, Vec<u8>)> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "not an HTTP answer");
    let end = all.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(bad)?;
    let head = String::from_utf8_lossy(&all[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let status: u16 = lines.next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).ok_or_else(bad)?;
    let mut location = None;
    let mut chunked = false;
    let mut length = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { continue };
        match name.trim().to_ascii_lowercase().as_str() {
            "location" => location = Some(value.trim().to_string()),
            "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
            "content-length" => length = value.trim().parse::<usize>().ok(),
            _ => {}
        }
    }
    let rest = &all[end + 4..];
    let body = if chunked {
        let mut body = Vec::new();
        let mut at = 0;
        loop {
            let line_end = rest[at..].windows(2).position(|w| w == b"\r\n").ok_or_else(bad)? + at;
            let size = usize::from_str_radix(String::from_utf8_lossy(&rest[at..line_end]).split(';').next().unwrap_or("").trim(), 16).map_err(|_| bad())?;
            at = line_end + 2;
            if size == 0 {
                break body;
            }
            body.extend_from_slice(rest.get(at..at + size).ok_or_else(bad)?);
            at += size + 2;
        }
    } else {
        match length {
            Some(n) => rest.get(..n).ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "the answer was cut"))?.to_vec(),
            None => rest.to_vec(),
        }
    };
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
    fn an_http1_answer_is_read_plain_and_chunked() {
        let plain = b"HTTP/1.1 302 Found\r\nLocation: https://example.com/x\r\nContent-Length: 3\r\n\r\nabc";
        assert_eq!(http1_answer(plain).unwrap(), (302, Some("https://example.com/x".into()), b"abc".to_vec()));
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(http1_answer(chunked).unwrap(), (200, None, b"abcde".to_vec()));
    }

    /// GitHub over HTTP/1.1 alone, as through a network that speaks only that: `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore]
    async fn the_latest_release_is_found_over_http1() {
        let tcp = tokio::net::TcpStream::connect("github.com:443").await.unwrap();
        let mut config = (*tls::public()).clone();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config)).connect("github.com".try_into().unwrap(), tcp).await.unwrap();
        let (status, location, _) = get_http1(tls, "github.com", "/matrixdurden/tunnel/releases/latest", "tunnel/test").await.unwrap();
        assert_eq!(status, 302);
        assert!(location.unwrap().contains("/releases/tag/v"));
    }

    #[test]
    fn versions_are_compared_as_numbers() {
        assert_eq!(numbers("v0.1.10"), Some((0, 1, 10)));
        assert!(numbers("0.1.10") > numbers("0.1.9"));
        assert!(!newer("0.0.1"));
        assert!(newer("99.0.0"));
    }
}
