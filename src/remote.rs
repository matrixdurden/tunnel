//! The client's way to its server: one TLS connection carrying HTTP/2, which every connection, UDP flow and DNS
//! question of the computer shares. To the network in between it is HTTPS to the site the link names.
//!
//! Each request carries the link's token (`authorization`) and where it goes (`x-to`); the paths say what it is:
//! `/t` a TCP connection, `/u` a UDP flow, `/d` a DNS question (`server`).

use crate::h2io::{self, H2Stream};
use crate::{link::Link, net, tls};
use bytes::Bytes;
use h2::client::SendRequest;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::Mutex;

pub struct Remote {
    link: Link,
    address: SocketAddr,
    open: Mutex<Option<SendRequest<Bytes>>>,
}

impl Remote {
    /// The server of a link; its name is looked up once, now.
    pub async fn new(link: Link) -> io::Result<Remote> {
        let address = tokio::net::lookup_host(link.place())
            .await?
            .find(|a| a.is_ipv4())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{} has no IPv4 address", link.host)))?;
        Ok(Remote { link, address, open: Mutex::new(None) })
    }

    async fn connect(&self) -> io::Result<SendRequest<Bytes>> {
        let attempt = async {
            let tcp = net::tcp(self.address).await?;
            let name = rustls::pki_types::ServerName::try_from(self.link.sni.clone()).map_err(io::Error::other)?;
            let tls = tokio_rustls::TlsConnector::from(tls::pinned(self.link.pin)).connect(name, tcp).await?;
            let (send, connection) = h2::client::Builder::new()
                .initial_window_size(4 << 20)
                .initial_connection_window_size(16 << 20)
                .handshake(tls)
                .await
                .map_err(io::Error::other)?;
            tokio::spawn(async move {
                if let Err(e) = connection.await {
                    crate::say(&format!("the connection to the server ended: {e}"));
                }
            });
            Ok(send)
        };
        tokio::time::timeout(Duration::from_secs(10), attempt).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the server does not answer"))?
    }

    /// A request ready to send: on the open connection, or a new one if that one is gone.
    async fn ready(&self) -> io::Result<SendRequest<Bytes>> {
        let mut open = self.open.lock().await;
        if let Some(send) = open.clone()
            && let Ok(send) = send.ready().await {
                return Ok(send);
            }
        let send = self.connect().await?.ready().await.map_err(io::Error::other)?;
        *open = Some(send.clone());
        Ok(send)
    }

    fn request(&self, path: &str, to: Option<SocketAddr>) -> http::Request<()> {
        let mut request = http::Request::post(format!("https://{}{path}", self.link.sni)).header("authorization", format!("Bearer {}", self.link.token));
        if let Some(to) = to {
            request = request.header("x-to", to.to_string());
        }
        request.body(()).unwrap()
    }

    /// A stream to `to`, TCP (`/t`) or UDP (`/u`): usable at once, before the server has answered.
    pub async fn open(&self, path: &str, to: SocketAddr) -> io::Result<H2Stream> {
        let mut send = self.ready().await?;
        let (answer, body) = send.send_request(self.request(path, Some(to)), false).map_err(io::Error::other)?;
        Ok(H2Stream::asked(body, answer))
    }

    /// A DNS question, answered by the server's resolver.
    pub async fn ask(&self, query: Vec<u8>) -> io::Result<Vec<u8>> {
        let mut send = self.ready().await?;
        let (answer, mut body) = send.send_request(self.request("/d", None), false).map_err(io::Error::other)?;
        body.send_data(Bytes::from(query), true).map_err(io::Error::other)?;
        let answer = tokio::time::timeout(Duration::from_secs(8), answer).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?.map_err(io::Error::other)?;
        if answer.status() != http::StatusCode::OK {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("the server answered {}", answer.status())));
        }
        h2io::read_body(answer.into_body(), 65535).await
    }

    /// Whether the server answers and takes the link: a DNS question through it.
    pub async fn check(&self) -> io::Result<()> {
        let answer = self.ask(crate::dns::ask("one.one.one.one", crate::dns::A)).await?;
        if crate::dns::addresses(&answer).is_empty() {
            return Err(io::Error::other("the server answers, but its resolver does not"));
        }
        Ok(())
    }
}
