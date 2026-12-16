//! What a running service has carried, for the screen of `tunnel`: connections open and in all, bytes each way. The
//! service counts as the bytes pass and writes the counts to its own file every second; the screen reads the file.

use crate::system::{self, Service};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

static IN: AtomicU64 = AtomicU64::new(0);
static OUT: AtomicU64 = AtomicU64::new(0);
static OPEN: AtomicU64 = AtomicU64::new(0);
static ALL: AtomicU64 = AtomicU64::new(0);

/// The counts as the file holds them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Bytes that came to the computer.
    pub down: u64,
    /// Bytes that left it.
    pub up: u64,
    pub open: u64,
    pub all: u64,
}

impl Counts {
    fn now() -> Counts {
        Counts { down: IN.load(Ordering::Relaxed), up: OUT.load(Ordering::Relaxed), open: OPEN.load(Ordering::Relaxed), all: ALL.load(Ordering::Relaxed) }
    }

    fn text(&self) -> String {
        format!("down = {}\nup = {}\nopen = {}\nall = {}\n", self.down, self.up, self.open, self.all)
    }

    fn parse(text: &str) -> Counts {
        let value = |name: &str| text.lines().filter_map(|l| l.split_once('=')).find(|(k, _)| k.trim() == name).and_then(|(_, v)| v.trim().parse().ok()).unwrap_or(0);
        Counts { down: value("down"), up: value("up"), open: value("open"), all: value("all") }
    }
}

fn path(service: Service) -> std::path::PathBuf {
    system::folder().join(format!("{}.stats", service.name()))
}

/// The counts of a running service, if it writes them.
pub fn read(service: Service) -> Option<Counts> {
    std::fs::read_to_string(path(service)).ok().map(|t| Counts::parse(&t))
}

/// Writes the counts every second until dropped, then takes the file away.
pub struct Writer {
    task: tokio::task::JoinHandle<()>,
    service: Service,
}

impl Writer {
    pub fn start(service: Service) -> Writer {
        let task = tokio::spawn(async move {
            loop {
                let _ = std::fs::write(path(service), Counts::now().text());
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        Writer { task, service }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(path(self.service));
    }
}

/// A connection of the computer, counted while it lasts: reading from it is what leaves, writing to it what comes.
pub struct Counted<S> {
    inner: S,
}

impl<S> Counted<S> {
    pub fn new(inner: S) -> Self {
        OPEN.fetch_add(1, Ordering::Relaxed);
        ALL.fetch_add(1, Ordering::Relaxed);
        Counted { inner }
    }
}

impl<S> Drop for Counted<S> {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let polled = Pin::new(&mut self.get_mut().inner).poll_read(cx, buf);
        OUT.fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.get_mut().inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = &polled {
            IN.fetch_add(*n as u64, Ordering::Relaxed);
        }
        polled
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// An amount of bytes as a person reads it: `912 B`, `4.2 MB`.
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 { format!("{n} B") } else { format!("{value:.1} {}", UNITS[unit]) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_read_back_as_written() {
        let counts = Counts { down: 5, up: 7, open: 2, all: 9 };
        assert_eq!(Counts::parse(&counts.text()), counts);
    }

    #[test]
    fn bytes_are_written_for_people() {
        assert_eq!(bytes(912), "912 B");
        assert_eq!(bytes(4_200_000), "4.2 MB");
        assert_eq!(bytes(1_500_000_000), "1.5 GB");
    }
}
