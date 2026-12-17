//! The link a server gives: everything a client needs to reach it and to know it is talking to that server.
//!
//! `tunnel:<code>`: one word of letters, digits, `-` and `_`, so that it can be pasted into any terminal and any chat
//! as it is (no `&` for PowerShell, no `?` for a shell, no dot for a chat to make a link of). The code holds, in
//! base64: a version byte, the token, the host, the port, the pin and the name, each string after its length.
//!
//! The token proves the client to the server; the pin is the SHA-256 of the server's certificate, so the client trusts
//! that certificate alone; the name is what the client says it is visiting, all the network in between can read.
//!
//! A link may also carry a way through SSH (`ssh`): the SSH port, the user and a key of its own that may do nothing
//! but reach the tunnel's server inside the computer (`system::allow_ssh_key`). It is for a server whose router lets
//! only SSH in; the client goes through SSH, and inside it through the same TLS as ever.
//!
//! The first releases wrote `tunnel://<token>@<host>:<port>?pin=<pin>&sni=<name>`; such a link is still read.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// A link without a way through SSH, and one with it.
const VERSION: u8 = 1;
const WITH_SSH: u8 = 2;

/// The way through SSH: the port SSH answers on, the user, and the seed of the link's own Ed25519 key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ssh {
    pub port: u16,
    pub user: String,
    pub key: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub token: String,
    pub host: String,
    pub port: u16,
    pub pin: [u8; 32],
    pub sni: String,
    pub ssh: Option<Ssh>,
}

impl Link {
    pub fn parse(text: &str) -> Result<Link, String> {
        // What pasting adds around a link: spaces, quotes, the brackets of a chat.
        let text = text.trim().trim_matches(|c: char| c == '\'' || c == '"' || c == '<' || c == '>' || c == '`');
        let bad = |why: &str| format!("not a tunnel link ({why}): {text}");
        let link = if text.starts_with("tunnel://") {
            Self::parse_first(text).map_err(|why| bad(&why))?
        } else {
            let code = text.strip_prefix("tunnel:").ok_or_else(|| bad("it must start with tunnel:"))?;
            let bytes = URL_SAFE_NO_PAD.decode(code).map_err(|_| bad("it is cut or changed"))?;
            Self::decode(&bytes).ok_or_else(|| bad("it is cut or changed"))?
        };
        if link.token.is_empty() || link.host.is_empty() || link.sni.is_empty() || link.port == 0 {
            return Err(bad("a part is empty"));
        }
        Ok(link)
    }

    fn decode(bytes: &[u8]) -> Option<Link> {
        let mut reader = Reader { bytes, at: 0 };
        let version = reader.take(1)?[0];
        if version != VERSION && version != WITH_SSH {
            return None;
        }
        let (token, host) = (reader.string()?, reader.string()?);
        let port = u16::from_be_bytes(reader.take(2)?.try_into().ok()?);
        let pin: [u8; 32] = reader.take(32)?.try_into().ok()?;
        let sni = reader.string()?;
        let ssh = if version == WITH_SSH {
            let port = u16::from_be_bytes(reader.take(2)?.try_into().ok()?);
            let user = reader.string()?;
            let key: [u8; 32] = reader.take(32)?.try_into().ok()?;
            Some(Ssh { port, user, key })
        } else {
            None
        };
        (reader.at == bytes.len()).then_some(Link { token, host, port, pin, sni, ssh })
    }

    /// The form of the first releases.
    fn parse_first(text: &str) -> Result<Link, String> {
        let rest = text.strip_prefix("tunnel://").ok_or("it must start with tunnel:")?;
        let (token, rest) = rest.split_once('@').ok_or("no token")?;
        let (place, query) = rest.split_once('?').ok_or("no pin")?;
        let (host, port) = place.rsplit_once(':').ok_or("no port")?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port: u16 = port.parse().map_err(|_| "the port is not a number")?;
        let (mut pin, mut sni) = (None, None);
        for pair in query.split('&') {
            match pair.split_once('=') {
                Some(("pin", value)) => pin = Some(value),
                Some(("sni", value)) => sni = Some(value),
                _ => {}
            }
        }
        let pin = URL_SAFE_NO_PAD.decode(pin.ok_or("no pin")?).map_err(|_| "the pin is not base64")?;
        let pin: [u8; 32] = pin.try_into().map_err(|_| "the pin is not 32 bytes")?;
        let sni = sni.ok_or("no sni")?;
        Ok(Link { token: token.to_string(), host: host.to_string(), port, pin, sni: sni.to_string(), ssh: None })
    }

    /// The host and port as they are dialed: an IPv6 address in brackets.
    pub fn place(&self) -> String {
        if self.host.contains(':') { format!("[{}]:{}", self.host, self.port) } else { format!("{}:{}", self.host, self.port) }
    }
}

/// Reads the parts of a code one after another.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let part = self.bytes.get(self.at..self.at + n)?;
        self.at += n;
        Some(part)
    }

    /// A string after its length.
    fn string(&mut self) -> Option<String> {
        let len = self.take(1)?[0] as usize;
        String::from_utf8(self.take(len)?.to_vec()).ok()
    }
}

impl std::fmt::Display for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut bytes = vec![if self.ssh.is_some() { WITH_SSH } else { VERSION }];
        let mut string = |s: &str| {
            bytes.push(s.len() as u8);
            bytes.extend_from_slice(s.as_bytes());
        };
        string(&self.token);
        string(&self.host);
        bytes.extend_from_slice(&self.port.to_be_bytes());
        bytes.extend_from_slice(&self.pin);
        bytes.push(self.sni.len() as u8);
        bytes.extend_from_slice(self.sni.as_bytes());
        if let Some(ssh) = &self.ssh {
            bytes.extend_from_slice(&ssh.port.to_be_bytes());
            bytes.push(ssh.user.len() as u8);
            bytes.extend_from_slice(ssh.user.as_bytes());
            bytes.extend_from_slice(&ssh.key);
        }
        write!(f, "tunnel:{}", URL_SAFE_NO_PAD.encode(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(host: &str) -> Link {
        Link { token: "abc_DEF-123".into(), host: host.into(), port: 443, pin: [7; 32], sni: "www.example.com".into(), ssh: None }
    }

    #[test]
    fn a_link_reads_back_as_it_was_written() {
        for host in ["203.0.113.7", "vpn.example.com", "2001:db8::1"] {
            assert_eq!(Link::parse(&link(host).to_string()), Ok(link(host)));
        }
    }

    #[test]
    fn a_way_through_ssh_reads_back() {
        let mut through = link("203.0.113.7");
        through.ssh = Some(Ssh { port: 60001, user: "someone".into(), key: [3; 32] });
        assert_eq!(Link::parse(&through.to_string()), Ok(through));
    }

    #[test]
    fn a_link_is_one_word_any_terminal_and_chat_takes_as_it_is() {
        let text = link("vpn.example.com").to_string();
        let code = text.strip_prefix("tunnel:").unwrap();
        assert!(code.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'), "{text}");
    }

    #[test]
    fn what_pasting_adds_is_left_aside() {
        let text = link("203.0.113.7").to_string();
        assert_eq!(Link::parse(&format!("  '{text}' ")), Ok(link("203.0.113.7")));
        assert_eq!(Link::parse(&format!("\"{text}\"")), Ok(link("203.0.113.7")));
    }

    #[test]
    fn a_link_of_the_first_releases_is_still_read() {
        let first = format!("tunnel://abc_DEF-123@203.0.113.7:443?pin={}&sni=www.example.com", URL_SAFE_NO_PAD.encode([7u8; 32]));
        assert_eq!(Link::parse(&first), Ok(link("203.0.113.7")));
    }

    #[test]
    fn a_wrong_link_says_what_is_wrong() {
        assert!(Link::parse("vless://x@1.2.3.4:443").unwrap_err().contains("tunnel:"));
        let text = link("203.0.113.7").to_string();
        assert!(Link::parse(&text[..text.len() - 6]).unwrap_err().contains("cut or changed"));
        assert!(Link::parse("tunnel://t@1.2.3.4:443?sni=a").unwrap_err().contains("no pin"));
    }
}
