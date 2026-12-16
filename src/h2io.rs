//! One HTTP/2 stream as a byte stream: what the tunnel carries a connection, a UDP flow or a DNS question in.
//!
//! Between the client and the server the tunnel is an ordinary HTTP/2 connection inside TLS; each connection of the
//! computer is one of its streams. HTTP/2 shares the connection between them fairly and holds back a stream whose
//! reader is slow, so one download does not stall the rest.

use bytes::Bytes;
use h2::client::ResponseFuture;
use h2::{RecvStream, SendStream};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// The most sent in one frame.
const CHUNK: usize = 64 * 1024;

enum Receive {
    /// The client's side before the server has answered: the stream is used at once, its answer comes later.
    Waiting(ResponseFuture),
    Open(RecvStream),
    Ended,
}

pub struct H2Stream {
    send: SendStream<Bytes>,
    receive: Receive,
    held: Bytes,
    shut: bool,
}

impl H2Stream {
    /// The server's side, or the client's once the answer is in.
    pub fn new(send: SendStream<Bytes>, receive: RecvStream) -> Self {
        H2Stream { send, receive: Receive::Open(receive), held: Bytes::new(), shut: false }
    }

    /// The client's side as soon as it asked.
    pub fn asked(send: SendStream<Bytes>, answer: ResponseFuture) -> Self {
        H2Stream { send, receive: Receive::Waiting(answer), held: Bytes::new(), shut: false }
    }
}

fn h2_error(e: h2::Error) -> io::Error {
    if e.reason() == Some(h2::Reason::NO_ERROR) { io::ErrorKind::UnexpectedEof.into() } else { io::Error::other(e) }
}

impl AsyncRead for H2Stream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.held.is_empty() {
                let n = this.held.len().min(buf.remaining());
                buf.put_slice(&this.held.split_to(n));
                return Poll::Ready(Ok(()));
            }
            match &mut this.receive {
                Receive::Waiting(answer) => {
                    let response = ready!(Pin::new(answer).poll(cx)).map_err(h2_error)?;
                    if response.status() != http::StatusCode::OK {
                        this.receive = Receive::Ended;
                        return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("the server answered {}", response.status()))));
                    }
                    this.receive = Receive::Open(response.into_body());
                }
                Receive::Open(body) => match ready!(body.poll_data(cx)) {
                    Some(Ok(data)) => {
                        let _ = body.flow_control().release_capacity(data.len());
                        this.held = data;
                    }
                    Some(Err(e)) => match h2_error(e) {
                        e if e.kind() == io::ErrorKind::UnexpectedEof => this.receive = Receive::Ended,
                        e => return Poll::Ready(Err(e)),
                    },
                    None => this.receive = Receive::Ended,
                },
                Receive::Ended => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.send.reserve_capacity(data.len().min(CHUNK));
        loop {
            match ready!(this.send.poll_capacity(cx)) {
                Some(Ok(0)) => continue,
                Some(Ok(room)) => {
                    let n = room.min(data.len());
                    this.send.send_data(Bytes::copy_from_slice(&data[..n]), false).map_err(h2_error)?;
                    return Poll::Ready(Ok(n));
                }
                Some(Err(e)) => return Poll::Ready(Err(h2_error(e))),
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shut {
            this.shut = true;
            let _ = this.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

/// A UDP datagram as it goes through a stream: its length, then itself.
pub async fn write_datagram<W: AsyncWrite + Unpin>(to: &mut W, datagram: &[u8]) -> io::Result<()> {
    let mut frame = Vec::with_capacity(2 + datagram.len());
    frame.extend_from_slice(&(datagram.len() as u16).to_be_bytes());
    frame.extend_from_slice(datagram);
    to.write_all(&frame).await
}

pub async fn read_datagram<R: AsyncRead + Unpin>(from: &mut R, into: &mut Vec<u8>) -> io::Result<()> {
    let len = from.read_u16().await? as usize;
    into.resize(len, 0);
    from.read_exact(into).await?;
    Ok(())
}

/// Reads a whole body, up to `most` bytes.
pub async fn read_body(mut body: RecvStream, most: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(data) = body.data().await {
        let data = data.map_err(h2_error)?;
        let _ = body.flow_control().release_capacity(data.len());
        if out.len() + data.len() > most {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "the body is too long"));
        }
        out.extend_from_slice(&data);
    }
    Ok(out)
}
