//! Getting past a DPI filter that reads which site a connection opens.
//!
//! The filter reads the site's name from the first thing a connection sends: the TLS ClientHello (its SNI) or an HTTP
//! request's `Host` line. That first message is sent so the filter cannot read it whole: a ClientHello is cut into two
//! TLS records in the middle of the name, an HTTP request into two TCP segments in the middle of the `Host` value. The
//! server reassembles both, as TLS and TCP require it to; everything after the first message passes untouched.
//!
//! Some servers do not: the firewalls in front of many Turkish state sites, banks and universities refuse a ClientHello
//! in two records. A connection the site refuses is opened again with its first message whole, and the site's name is
//! kept so that its later connections go whole from the start (`carry`). The public sector's domains, which the filter
//! does not block, go whole from the start (`PUBLIC`).
//!
//! `carry` is a connection carried for the computer (the client in `dpi` mode, the server); `Desync` is one of the
//! program's own, which no site refuses.

use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{LazyLock, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

/// The domains of the Turkish public sector: the filter does not block them, and many of their firewalls refuse a cut.
const PUBLIC: [&str; 8] = ["gov.tr", "bel.tr", "edu.tr", "k12.tr", "tsk.tr", "pol.tr", "mil.tr", "kep.tr"];

/// The sites that refused a cut since the program started.
static REFUSED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);

/// Whether a site's first message goes whole.
fn whole(name: &str) -> bool {
    PUBLIC.iter().any(|d| name == *d || name.strip_suffix(d).is_some_and(|rest| rest.ends_with('.'))) || REFUSED.lock().unwrap().contains(name)
}

/// The site's name in a first message: a ClientHello's server name or an HTTP request's `Host`.
pub fn name(first: &[u8]) -> Option<String> {
    let name = match sni_span(first) {
        Some((start, len)) => String::from_utf8_lossy(&first[start..start + len]).into_owned(),
        None => {
            let head = &first[..find(first, b"\r\n\r\n")?];
            let at = find(&head.to_ascii_lowercase(), b"\r\nhost:")? + 7;
            let end = find(&head[at..], b"\r\n").map(|n| at + n).unwrap_or(head.len());
            let host = String::from_utf8_lossy(&head[at..end]).trim().to_string();
            host.rsplit_once(':').filter(|(_, port)| port.parse::<u16>().is_ok()).map(|(h, _)| h.to_string()).unwrap_or(host)
        }
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let valid = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_');
    valid.then_some(name)
}

/// The largest TLS record; a first message longer than this is not held back.
const MOST: usize = 5 + 16384;

/// Where the server name lies in a TLS record holding a ClientHello: its offset in the record and its length.
pub fn sni_span(record: &[u8]) -> Option<(usize, usize)> {
    let take = |at: usize, n: usize| record.get(at..at + n);
    let u16_at = |at: usize| take(at, 2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize);
    if record.first() != Some(&0x16) || record.get(5) != Some(&0x01) {
        return None;
    }
    // A ClientHello that goes on in another record was cut already: there is nothing to read, or to cut, here.
    let handshake = u32::from_be_bytes([0, *record.get(6)?, *record.get(7)?, *record.get(8)?]) as usize;
    if 5 + 4 + handshake > record.len() {
        return None;
    }
    // Record header 5, handshake header 4, version 2, random 32.
    let mut at = 5 + 4 + 2 + 32;
    at += 1 + *record.get(at)? as usize; // session id
    at += 2 + u16_at(at)?; // cipher suites
    at += 1 + *record.get(at)? as usize; // compression methods
    let end = (at + 2 + u16_at(at)?).min(record.len());
    at += 2;
    while at + 4 <= end {
        let (kind, len) = (u16_at(at)?, u16_at(at + 2)?);
        if kind == 0 {
            // Server name list: list length 2, name type 1, name length 2, name.
            let name_len = u16_at(at + 4 + 3)?;
            let start = at + 4 + 5;
            return (start + name_len <= record.len()).then_some((start, name_len));
        }
        at += 4 + len;
    }
    None
}

/// A whole TLS handshake record cut into two records, in the middle of the server name if it has one.
pub fn split_hello(record: &[u8]) -> Vec<Vec<u8>> {
    let payload = &record[5..];
    let cut = match sni_span(record) {
        Some((start, len)) => start - 5 + len / 2,
        None => 1,
    }
    .clamp(1, payload.len().saturating_sub(1).max(1));
    let piece = |bytes: &[u8]| {
        let mut out = Vec::with_capacity(5 + bytes.len());
        out.extend_from_slice(&record[..3]);
        out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(bytes);
        out
    };
    if payload.len() < 2 { vec![record.to_vec()] } else { vec![piece(&payload[..cut]), piece(&payload[cut..])] }
}

/// What the first bytes of a connection are, as far as they tell.
enum First {
    /// More bytes are needed to tell, or to have the whole first message.
    Wait,
    /// The first message, already cut into the pieces to send one by one.
    Cut(Vec<Vec<u8>>),
    /// Nothing to hide: send as it is.
    Plain,
}

fn first(buf: &[u8]) -> First {
    if buf.is_empty() {
        return First::Wait;
    }
    if buf[0] == 0x16 {
        if buf.len() < 5 {
            return First::Wait;
        }
        if buf[1] != 0x03 {
            return First::Plain;
        }
        let need = 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize;
        if buf.len() < need {
            return if need > MOST { First::Plain } else { First::Wait };
        }
        if buf.get(5) == Some(&0x01) && sni_span(&buf[..need]).is_none() {
            return First::Plain;
        }
        let mut pieces = split_hello(&buf[..need]);
        if buf.len() > need {
            pieces.push(buf[need..].to_vec());
        }
        return First::Cut(pieces);
    }
    const METHODS: [&[u8]; 6] = [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"OPTIONS ", b"DELETE "];
    let method = METHODS.iter().any(|m| buf.starts_with(&m[..m.len().min(buf.len())]));
    if !method {
        return First::Plain;
    }
    if !METHODS.iter().any(|m| buf.starts_with(m)) {
        return First::Wait;
    }
    let Some(head_end) = find(buf, b"\r\n\r\n") else {
        return if buf.len() > 8192 { First::Plain } else { First::Wait };
    };
    let head = &buf[..head_end];
    let lower: Vec<u8> = head.to_ascii_lowercase();
    match find(&lower, b"\r\nhost:") {
        Some(at) => {
            let value = at + 7;
            let line_end = find(&head[value..], b"\r\n").map(|n| value + n).unwrap_or(head.len());
            let cut = value + (line_end - value) / 2 + 1;
            First::Cut(vec![buf[..cut].to_vec(), buf[cut..].to_vec()])
        }
        None => First::Plain,
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

enum State {
    /// Holding the first bytes until the first message is whole.
    Collect(Vec<u8>),
    /// Sending the pieces of the first message, each on its own.
    Send(VecDeque<Vec<u8>>, usize),
    /// Everything after the first message.
    Pass,
}

/// An outgoing connection whose first message the filter cannot read whole.
pub struct Desync<S> {
    inner: S,
    state: State,
}

impl<S> Desync<S> {
    pub fn new(inner: S) -> Self {
        Desync { inner, state: State::Collect(Vec::new()) }
    }
}

impl<S: AsyncWrite + Unpin> Desync<S> {
    /// Sends the pieces still waiting, flushing after each so each leaves as its own segment.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let State::Send(pieces, sent) = &mut self.state {
            let Some(piece) = pieces.front() else {
                self.state = State::Pass;
                break;
            };
            if *sent < piece.len() {
                let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &piece[*sent..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                *sent += n;
                continue;
            }
            ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            pieces.pop_front();
            *sent = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Desync<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                State::Collect(buf) => {
                    buf.extend_from_slice(data);
                    match first(buf) {
                        First::Wait => return Poll::Ready(Ok(data.len())),
                        First::Cut(pieces) => this.state = State::Send(pieces.into(), 0),
                        First::Plain => this.state = State::Send(VecDeque::from([std::mem::take(buf)]), 0),
                    }
                    // The data is taken; sending it may wait, but the caller need not.
                    let _ = this.poll_drain(cx)?;
                    return Poll::Ready(Ok(data.len()));
                }
                State::Send(..) => ready!(this.poll_drain(cx))?,
                State::Pass => return Pin::new(&mut this.inner).poll_write(cx, data),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // A first message that is not whole yet is held: sending it now would show the name.
        if let State::Collect(_) = this.state {
            return Poll::Ready(Ok(()));
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let State::Collect(buf) = &mut this.state {
            let rest = std::mem::take(buf);
            this.state = State::Send(VecDeque::from([rest]), 0);
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Desync<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

/// The first answer to a cut first message, if the site took it: a TLS alert or a closed connection is a refusal.
async fn first_answer(target: &mut TcpStream) -> Option<Vec<u8>> {
    let mut answer = vec![0; 16 * 1024];
    match tokio::time::timeout(Duration::from_secs(4), target.read(&mut answer)).await {
        Ok(Ok(n)) if n > 0 && answer[0] != 0x15 => {
            answer.truncate(n);
            Some(answer)
        }
        _ => None,
    }
}

/// Carries a connection of the computer to `to` over `target`: its first message cut, or whole when the site takes
/// only that (see the module).
pub async fn carry<A: AsyncRead + AsyncWrite + Unpin>(app: &mut A, mut target: TcpStream, to: SocketAddr) -> io::Result<()> {
    let mut opening = Vec::new();
    let mut buf = vec![0; 16 * 1024];
    let pieces = loop {
        tokio::select! {
            got = app.read(&mut buf) => {
                let n = got?;
                if n == 0 {
                    break None;
                }
                opening.extend_from_slice(&buf[..n]);
                match first(&opening) {
                    First::Wait => continue,
                    First::Cut(pieces) => break Some(pieces),
                    First::Plain => break None,
                }
            }
            // A server that speaks first (mail, SSH servers) gets nothing cut.
            ready = target.readable(), if opening.is_empty() => {
                ready?;
                break None;
            }
        }
    };
    let name = name(&opening);
    match pieces.filter(|_| !name.as_deref().is_some_and(whole)) {
        None => target.write_all(&opening).await?,
        Some(pieces) => {
            for piece in &pieces {
                target.write_all(piece).await?;
            }
            match first_answer(&mut target).await {
                Some(answer) => app.write_all(&answer).await?,
                None => {
                    if let Some(name) = &name {
                        crate::say(&format!("{name} refused the cut: it goes whole from now on"));
                        let mut refused = REFUSED.lock().unwrap();
                        if refused.len() >= 10_000 {
                            refused.clear();
                        }
                        refused.insert(name.clone());
                    }
                    target = crate::net::tcp(to).await?;
                    target.write_all(&opening).await?;
                }
            }
        }
    }
    tokio::io::copy_bidirectional(app, &mut target).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A ClientHello as a browser sends it, made by hand: the parts that matter here, with the name in its place.
    fn hello(name: &str) -> Vec<u8> {
        let mut sni = vec![0, 0];
        let list_len = (name.len() + 3) as u16;
        sni.extend_from_slice(&(list_len + 2).to_be_bytes());
        sni.extend_from_slice(&list_len.to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name.as_bytes());
        let other = [0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]; // ec_point_formats
        let mut exts = other.to_vec();
        exts.extend_from_slice(&sni);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[9; 32]);
        body.extend_from_slice(&[32]);
        body.extend_from_slice(&[1; 32]);
        body.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut handshake = vec![0x01, 0, (body.len() >> 8) as u8, body.len() as u8];
        handshake.extend_from_slice(&body);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn the_name_is_found_where_it_is() {
        let record = hello("discord.com");
        let (start, len) = sni_span(&record).unwrap();
        assert_eq!(&record[start..start + len], b"discord.com");
    }

    #[test]
    fn a_hello_is_cut_in_the_middle_of_the_name_into_two_whole_records() {
        let record = hello("discord.com");
        let pieces = split_hello(&record);
        assert_eq!(pieces.len(), 2);
        let mut payload = Vec::new();
        for piece in &pieces {
            assert_eq!(&piece[..3], &record[..3]);
            assert_eq!(u16::from_be_bytes([piece[3], piece[4]]) as usize, piece.len() - 5);
            assert!(!piece.windows(11).any(|w| w == b"discord.com"));
            payload.extend_from_slice(&piece[5..]);
        }
        assert_eq!(payload, record[5..]);
    }

    #[test]
    fn an_http_request_is_cut_in_its_host() {
        let request = b"GET / HTTP/1.1\r\nHost: discord.com\r\nAccept: */*\r\n\r\n";
        let First::Cut(pieces) = first(request) else { panic!("not cut") };
        assert_eq!(pieces.concat(), request);
        assert!(!pieces.iter().any(|p| p.windows(11).any(|w| w == b"discord.com")));
    }

    #[test]
    fn other_traffic_passes_as_it_is() {
        assert!(matches!(first(b"SSH-2.0-OpenSSH"), First::Plain));
        assert!(matches!(first(&[0x16, 0x03]), First::Wait));
        assert!(matches!(first(b"GE"), First::Wait));
    }

    #[tokio::test]
    async fn a_hello_written_in_parts_arrives_whole_and_cut() {
        let record = hello("discord.com");
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let mut out = Desync::new(near);
        out.write_all(&record[..20]).await.unwrap();
        out.flush().await.unwrap();
        out.write_all(&record[20..]).await.unwrap();
        out.write_all(b"after").await.unwrap();
        out.shutdown().await.unwrap();
        let mut got = Vec::new();
        far.read_to_end(&mut got).await.unwrap();
        let mut expected = split_hello(&record).concat();
        expected.extend_from_slice(b"after");
        assert_eq!(got, expected);
    }

    #[test]
    fn the_name_is_read_from_a_hello_and_from_a_request() {
        assert_eq!(name(&hello("Discord.com")).as_deref(), Some("discord.com"));
        assert_eq!(name(b"GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n").as_deref(), Some("example.com"));
        assert_eq!(name(b"SSH-2.0-OpenSSH"), None);
    }

    #[test]
    fn a_hello_cut_already_is_not_cut_again() {
        let pieces = split_hello(&hello("www.turkiye.gov.tr"));
        assert_eq!(name(&pieces[0]), None);
        assert!(matches!(first(&pieces[0]), First::Plain));
    }

    #[test]
    fn the_public_sector_goes_whole() {
        assert!(whole("www.turkiye.gov.tr") && whole("gov.tr") && whole("www.metu.edu.tr") && whole("www.ankara.bel.tr"));
        assert!(!whole("discord.com") && !whole("notgov.tr"));
    }

    /// A server that closes a connection whose ClientHello came in more than one record, and answers one that came whole.
    async fn picky_server() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut head = [0; 5];
                    let Ok(_) = socket.read_exact(&mut head).await else { return };
                    let mut body = vec![0; u16::from_be_bytes([head[3], head[4]]) as usize];
                    let Ok(_) = socket.read_exact(&mut body).await else { return };
                    if sni_span(&[&head[..], &body].concat()).is_some() {
                        let _ = socket.write_all(b"took it").await;
                    }
                });
            }
        });
        at
    }

    #[tokio::test]
    async fn a_site_that_refuses_the_cut_gets_it_whole_and_is_remembered() {
        let to = picky_server().await;
        let (mut app, mut computer) = tokio::io::duplex(1 << 16);
        let target = TcpStream::connect(to).await.unwrap();
        let carried = tokio::spawn(async move { carry(&mut app, target, to).await });
        computer.write_all(&hello("picky.example")).await.unwrap();
        let mut got = [0; 7];
        computer.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"took it");
        assert!(whole("picky.example"));
        drop(computer);
        let _ = carried.await;
    }
}
