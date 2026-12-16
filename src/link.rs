//! The link a server gives: everything a client needs to reach it and to know it is talking to that server.
//!
//! `tunnel://<token>@<host>:<port>?pin=<certificate digest>&sni=<name>`
//!
//! The token proves the client to the server; the pin is the SHA-256 of the server's certificate, so the client trusts
//! that certificate alone; the name is what the client says it is visiting, all the network in between can read.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub token: String,
    pub host: String,
    pub port: u16,
    pub pin: [u8; 32],
    pub sni: String,
}

impl Link {
    pub fn parse(text: &str) -> Result<Link, String> {
        let bad = |why: &str| format!("not a tunnel link ({why}): {text}");
        let rest = text.trim().strip_prefix("tunnel://").ok_or_else(|| bad("it must start with tunnel://"))?;
        let (token, rest) = rest.split_once('@').ok_or_else(|| bad("no token"))?;
        let (place, query) = rest.split_once('?').ok_or_else(|| bad("no pin"))?;
        let (host, port) = place.rsplit_once(':').ok_or_else(|| bad("no port"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port: u16 = port.parse().map_err(|_| bad("the port is not a number"))?;
        let (mut pin, mut sni) = (None, None);
        for pair in query.split('&') {
            match pair.split_once('=') {
                Some(("pin", value)) => pin = Some(value),
                Some(("sni", value)) => sni = Some(value),
                _ => {}
            }
        }
        let pin = URL_SAFE_NO_PAD.decode(pin.ok_or_else(|| bad("no pin"))?).map_err(|_| bad("the pin is not base64"))?;
        let pin: [u8; 32] = pin.try_into().map_err(|_| bad("the pin is not 32 bytes"))?;
        let sni = sni.ok_or_else(|| bad("no sni"))?;
        if token.is_empty() || host.is_empty() || sni.is_empty() || port == 0 {
            return Err(bad("a part is empty"));
        }
        Ok(Link { token: token.to_string(), host: host.to_string(), port, pin, sni: sni.to_string() })
    }

    /// The host and port as they are dialed: an IPv6 address in brackets.
    pub fn place(&self) -> String {
        if self.host.contains(':') { format!("[{}]:{}", self.host, self.port) } else { format!("{}:{}", self.host, self.port) }
    }
}

impl std::fmt::Display for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "tunnel://{}@{}?pin={}&sni={}", self.token, self.place(), URL_SAFE_NO_PAD.encode(self.pin), self.sni)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_reads_back_as_it_was_written() {
        for host in ["203.0.113.7", "vpn.example.com", "2001:db8::1"] {
            let link = Link { token: "abc_DEF-123".into(), host: host.into(), port: 443, pin: [7; 32], sni: "www.example.com".into() };
            assert_eq!(Link::parse(&link.to_string()), Ok(link));
        }
    }

    #[test]
    fn a_wrong_link_says_what_is_wrong() {
        assert!(Link::parse("vless://x@1.2.3.4:443").unwrap_err().contains("tunnel://"));
        assert!(Link::parse("tunnel://t@1.2.3.4:443?sni=a").unwrap_err().contains("no pin"));
        assert!(Link::parse("tunnel://t@1.2.3.4:x?pin=AA&sni=a").unwrap_err().contains("port"));
    }
}
