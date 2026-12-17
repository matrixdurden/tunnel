//! What the tunnel keeps on disk, in its own folder (`system::folder`): the mode, the link, and the server's settings,
//! key and certificate. Each is a small file of its own; settings are `name = value` lines.

use crate::link::Link;
use crate::system;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::fs;
use std::io;
use std::path::PathBuf;

/// How the client sends the computer's traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Over the computer's own connection, past the filter.
    Dpi,
    /// Through the server of the saved link.
    On,
}

fn file(name: &str) -> PathBuf {
    system::folder().join(name)
}

/// Writes a file of the folder; a private one (keys, tokens) only the administrator reads.
fn write(name: &str, bytes: &[u8], private: bool) -> io::Result<()> {
    fs::create_dir_all(system::folder())?;
    let path = file(name);
    fs::write(&path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(if private { 0o600 } else { 0o644 }))?;
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

fn write_private(name: &str, bytes: &[u8]) -> io::Result<()> {
    write(name, bytes, true)
}

pub fn mode() -> Option<Mode> {
    match fs::read_to_string(file("mode")).ok()?.trim() {
        "dpi" => Some(Mode::Dpi),
        "on" => Some(Mode::On),
        _ => None,
    }
}

pub fn set_mode(mode: Mode) -> io::Result<()> {
    write("mode", if mode == Mode::Dpi { b"dpi\n" } else { b"on\n" }, false)
}

/// The client's mark that the computer's traffic is in the tunnel: there while it is, gone when it stops.
pub struct Ready;

impl Ready {
    pub fn mark() -> io::Result<Ready> {
        write("client.ready", b"", false)?;
        Ok(Ready)
    }
}

impl Drop for Ready {
    fn drop(&mut self) {
        let _ = fs::remove_file(file("client.ready"));
    }
}

pub fn ready() -> bool {
    file("client.ready").exists()
}

/// When the client's traffic went into the tunnel.
pub fn ready_since() -> Option<std::time::SystemTime> {
    fs::metadata(file("client.ready")).ok()?.modified().ok()
}

/// Takes away a mark a client that did not end well left.
pub fn unready() {
    let _ = fs::remove_file(file("client.ready"));
}

/// The interface the client's own connections leave by (Windows), for the commands that connect while it runs.
#[cfg(windows)]
pub fn set_way_out(index: u32) -> io::Result<()> {
    write("way-out", index.to_string().as_bytes(), false)
}

#[cfg(windows)]
pub fn way_out() -> Option<u32> {
    fs::read_to_string(file("way-out")).ok()?.trim().parse().ok()
}

/// What the person left on, which the computer comes back to when it starts: the client's mode (or none) and the
/// server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Wanted {
    pub client: Option<Mode>,
    pub server: bool,
}

pub fn wanted() -> Wanted {
    let text = fs::read_to_string(file("wanted")).unwrap_or_default();
    let value = |name: &str| text.lines().filter_map(|l| l.split_once('=')).find(|(k, _)| k.trim() == name).map(|(_, v)| v.trim().to_string());
    Wanted {
        client: match value("client").as_deref() {
            Some("dpi") => Some(Mode::Dpi),
            Some("on") => Some(Mode::On),
            _ => None,
        },
        server: value("server").as_deref() == Some("on"),
    }
}

pub fn set_wanted(wanted: Wanted) -> io::Result<()> {
    let client = match wanted.client {
        Some(Mode::Dpi) => "dpi",
        Some(Mode::On) => "on",
        None => "off",
    };
    write("wanted", format!("client = {client}\nserver = {}\n", if wanted.server { "on" } else { "off" }).as_bytes(), false)
}

pub fn link() -> Option<Link> {
    Link::parse(&fs::read_to_string(file("link")).ok()?).ok()
}

pub fn set_link(link: &Link) -> io::Result<()> {
    write_private("link", format!("{link}\n").as_bytes())
}

pub struct ServerSettings {
    pub port: u16,
    /// The address clients dial, as the link writes it.
    pub address: String,
    pub token: String,
    /// The site the client says it visits.
    pub sni: String,
    pub certificate: Vec<u8>,
    pub key: Vec<u8>,
    /// The way through SSH, when the computer's SSH lets it: its port and user.
    pub ssh: Option<(u16, String)>,
    /// The seed of the SSH key the links carry.
    pub ssh_key: [u8; 32],
    /// SSH's port, when the server shares it: what the internet sends there comes to the server first.
    pub share: Option<u16>,
}

/// The site a client says it visits, unless the server's settings name another.
pub const SNI: &str = "www.microsoft.com";

/// The name the links' SSH key goes by in `authorized_keys2`.
pub const SSH_KEY_NAME: &str = "tunnel-server";

fn new_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    let _ = aws_lc_rs::rand::fill(&mut seed);
    seed
}

impl ServerSettings {
    pub fn load() -> Option<ServerSettings> {
        let text = fs::read_to_string(file("server.conf")).ok()?;
        let value = |name: &str| text.lines().filter_map(|l| l.split_once('=')).find(|(k, _)| k.trim() == name).map(|(_, v)| v.trim().to_string());
        Some(ServerSettings {
            port: value("port")?.parse().ok()?,
            address: value("address")?,
            token: value("token")?,
            sni: value("sni").unwrap_or_else(|| SNI.to_string()),
            certificate: fs::read(file("server.crt")).ok()?,
            key: fs::read(file("server.key")).ok()?,
            ssh: value("ssh_port").and_then(|p| p.parse().ok()).zip(value("ssh_user")),
            ssh_key: fs::read(file("server.ssh")).ok().and_then(|k| k.try_into().ok()).unwrap_or_else(new_seed),
            share: value("share").and_then(|p| p.parse().ok()),
        })
    }

    /// New settings: a new key, certificate and token.
    pub fn new(address: String, port: u16) -> Result<ServerSettings, String> {
        let (certificate, key) = crate::tls::new_certificate()?;
        let mut token = [0u8; 24];
        aws_lc_rs::rand::fill(&mut token).map_err(|_| "no randomness".to_string())?;
        Ok(ServerSettings { port, address, token: URL_SAFE_NO_PAD.encode(token), sni: SNI.to_string(), certificate, key, ssh: None, ssh_key: new_seed(), share: None })
    }

    pub fn save(&self) -> io::Result<()> {
        write_private("server.key", &self.key)?;
        write_private("server.crt", &self.certificate)?;
        write_private("server.ssh", &self.ssh_key)?;
        let mut text = format!("port = {}\naddress = {}\ntoken = {}\nsni = {}\n", self.port, self.address, self.token, self.sni);
        if let Some((port, user)) = &self.ssh {
            text += &format!("ssh_port = {port}\nssh_user = {user}\n");
        }
        if let Some(port) = self.share {
            text += &format!("share = {port}\n");
        }
        write_private("server.conf", text.as_bytes())
    }

    /// The link straight to the server's port.
    pub fn link(&self) -> Link {
        Link { token: self.token.clone(), host: self.address.clone(), port: self.port, pin: crate::tls::pin(&self.certificate), sni: self.sni.clone(), ssh: None }
    }

    /// The link to SSH's port shared, when the server shares it.
    pub fn shared_link(&self) -> Option<Link> {
        Some(Link { port: self.share?, ..self.link() })
    }

    /// The link through SSH, when there is a way.
    pub fn ssh_link(&self) -> Option<Link> {
        let (port, user) = self.ssh.clone()?;
        Some(Link { ssh: Some(crate::link::Ssh { port, user, key: self.ssh_key }), ..self.link() })
    }

    /// The line `authorized_keys2` holds for the links' SSH key: it may do nothing but reach the tunnel's server,
    /// inside the computer.
    pub fn ssh_key_line(&self) -> String {
        use russh::keys::ssh_key::{PublicKey, private::Ed25519Keypair};
        let public = PublicKey::from(Ed25519Keypair::from_seed(&self.ssh_key).public).to_openssh().unwrap_or_default();
        format!("restrict,port-forwarding,permitopen=\"127.0.0.1:{}\",command=\"/bin/false\" {public} {SSH_KEY_NAME}", self.port)
    }
}
