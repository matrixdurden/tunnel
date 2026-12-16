//! DNS over HTTPS to the public resolvers: the network sees an HTTPS connection to a resolver, not the questions.
//!
//! The first resolver the network lets through is used, over one HTTP/2 connection that all questions share; the
//! connection's own ClientHello is cut like every other (`desync`), so a filter cannot pick it out by name. When none
//! answers, the question goes as plain DNS to the first of them.

use crate::{desync::Desync, h2io, net, tls};
use bytes::Bytes;
use h2::client::SendRequest;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::sync::Mutex;

const RESOLVERS: [(IpAddr, &str); 3] = [
    (IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), "cloudflare-dns.com"),
    (IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), "dns.google"),
    (IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), "dns.quad9.net"),
];

#[derive(Default)]
pub struct Doh {
    open: Mutex<Option<(SendRequest<Bytes>, &'static str)>>,
}

impl Doh {
    async fn connect() -> io::Result<(SendRequest<Bytes>, &'static str)> {
        let mut last = io::Error::other("no resolver");
        for (ip, name) in RESOLVERS {
            let attempt = async {
                let tcp = net::tcp(SocketAddr::new(ip, 443)).await?;
                let tls = tokio_rustls::TlsConnector::from(tls::public()).connect(name.try_into().unwrap(), Desync::new(tcp)).await?;
                let (send, connection) = h2::client::handshake(tls).await.map_err(io::Error::other)?;
                tokio::spawn(async move {
                    let _ = connection.await;
                });
                Ok::<_, io::Error>((send, name))
            };
            match tokio::time::timeout(Duration::from_secs(5), attempt).await {
                Ok(Ok(open)) => return Ok(open),
                Ok(Err(e)) => last = e,
                Err(_) => last = io::ErrorKind::TimedOut.into(),
            }
        }
        Err(last)
    }

    async fn ask_once(&self, query: &[u8]) -> io::Result<Vec<u8>> {
        let (send, name) = {
            let mut open = self.open.lock().await;
            if open.is_none() {
                *open = Some(Self::connect().await?);
            }
            open.clone().unwrap()
        };
        let request = http::Request::post(format!("https://{name}/dns-query"))
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .header("content-length", query.len())
            .body(())
            .unwrap();
        let mut send = send.ready().await.map_err(io::Error::other)?;
        let (answer, mut body) = send.send_request(request, false).map_err(io::Error::other)?;
        body.send_data(Bytes::copy_from_slice(query), true).map_err(io::Error::other)?;
        let answer = answer.await.map_err(io::Error::other)?;
        if answer.status() != http::StatusCode::OK {
            let status = answer.status();
            let said = h2io::read_body(answer.into_body(), 4096).await.unwrap_or_default();
            return Err(io::Error::other(format!("the resolver answered {status}: {}", String::from_utf8_lossy(&said).trim())));
        }
        h2io::read_body(answer.into_body(), 65535).await
    }

    /// Whether DNS over HTTPS itself works on this network, not its fallback: the resolver that answered.
    pub async fn check(&self) -> io::Result<&'static str> {
        let query = crate::dns::ask("example.com", crate::dns::A);
        tokio::time::timeout(Duration::from_secs(8), self.ask_once(&query)).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        Ok(self.open.lock().await.as_ref().map(|(_, name)| *name).unwrap_or("?"))
    }

    /// The answer to a DNS message, over HTTPS; once more on a new connection if the open one failed, then as plain DNS.
    pub async fn ask(&self, query: Vec<u8>) -> io::Result<Vec<u8>> {
        for _ in 0..2 {
            match tokio::time::timeout(Duration::from_secs(5), self.ask_once(&query)).await {
                Ok(Ok(answer)) => return Ok(answer),
                Ok(Err(e)) => crate::say(&format!("dns over https: {e}")),
                Err(_) => crate::say("dns over https: no answer in time"),
            }
            *self.open.lock().await = None;
        }
        let socket = net::udp(SocketAddr::new(RESOLVERS[0].0, 53)).await?;
        socket.send(&query).await?;
        let mut answer = vec![0; 65535];
        let n = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut answer)).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        answer.truncate(n);
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    /// Over HTTPS itself, not the plain DNS it falls back to: run with `cargo test -- --ignored` (it needs the internet).
    #[tokio::test]
    #[ignore]
    async fn the_public_resolvers_answer_over_https_many_at_once() {
        let doh = std::sync::Arc::new(super::Doh::default());
        let mut asked = Vec::new();
        for name in ["example.com", "github.com", "discord.com", "www.google.com", "www.bbc.co.uk", "www.msftconnecttest.com"] {
            let doh = doh.clone();
            asked.push(tokio::spawn(async move { (name, doh.ask_once(&crate::dns::ask(name, crate::dns::A)).await) }));
        }
        for asked in asked {
            let (name, answer) = asked.await.unwrap();
            let answer = answer.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(!crate::dns::addresses(&answer).is_empty(), "{name} has no address");
        }
    }
}
