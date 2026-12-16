//! Answering the computer's DNS questions without the network's own resolver, which a filter can make lie.
//!
//! The tunnel's DNS address (`system::DNS`) takes every question the computer asks. Questions are answered over HTTPS
//! (`doh`), or through the server when the tunnel goes through one; answers are kept for their time to live. Questions
//! for IPv6 addresses are answered with none: the tunnel carries IPv4, and a computer that gets no IPv6 address for a
//! site opens it over IPv4, inside the tunnel.

use std::collections::HashMap;
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const A: u16 = 1;
pub const AAAA: u16 = 28;

/// A question's name, in lowercase, its type, and where the question ends in the message.
pub fn question(msg: &[u8]) -> Option<(String, u16, usize)> {
    if msg.len() < 12 || u16::from_be_bytes([msg[4], msg[5]]) != 1 {
        return None;
    }
    let mut at = 12;
    let mut name = String::new();
    loop {
        let len = *msg.get(at)? as usize;
        at += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(msg.get(at..at + len)?).to_ascii_lowercase());
        at += len;
    }
    let kind = u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]);
    Some((name, kind, at + 4))
}

/// An answer that holds nothing: the name exists, but not with an address of this type.
pub fn empty_answer(query: &[u8]) -> Option<Vec<u8>> {
    let (_, _, end) = question(query)?;
    let mut out = query[..end].to_vec();
    out[2] = 0x80 | (query[2] & 0x01); // a response, recursion desired as asked
    out[3] = 0x80; // recursion available, no error
    out[6..12].fill(0);
    Some(out)
}

/// An answer that says the resolver failed.
pub fn failure(query: &[u8]) -> Option<Vec<u8>> {
    let mut out = empty_answer(query)?;
    out[3] = 0x82;
    Some(out)
}

/// A question asked by this program: one A question for a name.
pub fn ask(name: &str, kind: u16) -> Vec<u8> {
    let mut out = vec![0, 0, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.extend_from_slice(&[0, (kind >> 8) as u8, kind as u8, 0, 1]);
    out
}

/// Skips a name in a message, compressed or not, and says where it ends.
fn skip_name(msg: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *msg.get(at)?;
        if len & 0xc0 == 0xc0 {
            return Some(at + 2);
        }
        at += 1 + len as usize;
        if len == 0 {
            return Some(at);
        }
    }
}

/// The answers of a response: each record's type, time to live and data.
pub fn records(msg: &[u8]) -> Option<Vec<(u16, u32, &[u8])>> {
    let (_, _, mut at) = question(msg)?;
    let count = u16::from_be_bytes([msg[6], msg[7]]);
    let mut out = Vec::new();
    for _ in 0..count {
        at = skip_name(msg, at)?;
        let head = msg.get(at..at + 10)?;
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let ttl = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
        let len = u16::from_be_bytes([head[8], head[9]]) as usize;
        out.push((kind, ttl, msg.get(at + 10..at + 10 + len)?));
        at += 10 + len;
    }
    Some(out)
}

/// The IPv4 addresses a response gives.
pub fn addresses(msg: &[u8]) -> Vec<std::net::Ipv4Addr> {
    let records = records(msg).unwrap_or_default();
    records.iter().filter(|(kind, _, data)| *kind == A && data.len() == 4).map(|(_, _, d)| std::net::Ipv4Addr::new(d[0], d[1], d[2], d[3])).collect()
}

/// How long an answer is kept: its shortest time to live, between ten seconds and an hour; an empty or failed answer
/// half a minute.
fn keep_for(msg: &[u8]) -> Duration {
    let ttl = records(msg).and_then(|r| r.iter().map(|(_, ttl, _)| *ttl).min()).unwrap_or(30);
    Duration::from_secs(ttl.clamp(10, 3600) as u64)
}

/// An answer and until when it holds.
type Kept = (Vec<u8>, Instant);

/// Answers kept for their time to live, by name and type.
#[derive(Default)]
pub struct Cache {
    kept: Mutex<HashMap<(String, u16), Kept>>,
}

impl Cache {
    /// A kept answer to this question, with the question's own id.
    pub fn get(&self, query: &[u8]) -> Option<Vec<u8>> {
        let (name, kind, _) = question(query)?;
        let kept = self.kept.lock().unwrap();
        let (answer, until) = kept.get(&(name, kind))?;
        if Instant::now() >= *until {
            return None;
        }
        let mut answer = answer.clone();
        answer[..2].copy_from_slice(&query[..2]);
        Some(answer)
    }

    pub fn put(&self, answer: &[u8]) {
        let Some((name, kind, _)) = question(answer) else { return };
        let rcode = answer[3] & 0x0f;
        if rcode != 0 && rcode != 3 {
            return;
        }
        let mut kept = self.kept.lock().unwrap();
        if kept.len() > 10_000 {
            let now = Instant::now();
            kept.retain(|_, (_, until)| *until > now);
        }
        kept.insert((name, kind), (answer.to_vec(), Instant::now() + keep_for(answer)));
    }
}

/// Answers a question with `ask`, from the cache when it can; IPv6 questions get an empty answer.
pub async fn answer<F, Fut>(cache: &Cache, query: &[u8], ask: F) -> Option<Vec<u8>>
where
    F: FnOnce(Vec<u8>) -> Fut,
    Fut: Future<Output = io::Result<Vec<u8>>>,
{
    let (_, kind, _) = question(query)?;
    if kind == AAAA {
        return empty_answer(query);
    }
    if let Some(kept) = cache.get(query) {
        return Some(kept);
    }
    match ask(query.to_vec()).await {
        Ok(mut got) if got.len() >= 12 => {
            got[..2].copy_from_slice(&query[..2]);
            cache.put(&got);
            Some(got)
        }
        _ => failure(query),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(query: &[u8], ttl: u32, ip: [u8; 4]) -> Vec<u8> {
        let mut out = query.to_vec();
        out[2] = 0x81;
        out[3] = 0x80;
        out[7] = 1;
        out.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&[0, 4]);
        out.extend_from_slice(&ip);
        out
    }

    #[test]
    fn a_question_reads_back() {
        let query = ask("Discord.com", A);
        let (name, kind, end) = question(&query).unwrap();
        assert_eq!((name.as_str(), kind, end), ("discord.com", A, query.len()));
    }

    #[test]
    fn an_answer_gives_its_addresses_and_is_kept_for_its_time() {
        let query = ask("discord.com", A);
        let got = response(&query, 300, [162, 159, 128, 233]);
        assert_eq!(addresses(&got), vec![std::net::Ipv4Addr::new(162, 159, 128, 233)]);
        assert_eq!(keep_for(&got), Duration::from_secs(300));
        let cache = Cache::default();
        cache.put(&got);
        let mut again = ask("discord.com", A);
        again[..2].copy_from_slice(&[0xab, 0xcd]);
        let kept = cache.get(&again).unwrap();
        assert_eq!(&kept[..2], &[0xab, 0xcd]);
        assert_eq!(&kept[2..], &got[2..]);
    }

    #[tokio::test]
    async fn an_ipv6_question_gets_no_address() {
        let query = ask("discord.com", AAAA);
        let got = answer(&Cache::default(), &query, |_| async { panic!("asked") }).await.unwrap();
        assert_eq!(u16::from_be_bytes([got[6], got[7]]), 0);
        assert_eq!(got[3] & 0x0f, 0);
    }

    #[tokio::test]
    async fn a_failed_resolver_is_told_as_a_failure() {
        let query = ask("discord.com", A);
        let got = answer(&Cache::default(), &query, |_| async { Err(io::ErrorKind::TimedOut.into()) }).await.unwrap();
        assert_eq!(got[3] & 0x0f, 2);
    }
}
