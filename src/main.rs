//! tunnel: a computer's traffic past network blocks, on Linux and Windows.
//!
//! Two ways: `tunnel dpi` sends it over the computer's own connection in a form a DPI filter cannot read the sites
//! of; `tunnel on <link>` sends all of it through a server of one's own, which `tunnel server` makes of any computer.
//! Everything runs in a background service; the commands start and stop it.

mod client;
mod desync;
mod dns;
mod doh;
mod h2io;
mod link;
mod log;
mod net;
mod remote;
mod report;
mod server;
mod state;
mod stats;
mod system;
mod tls;
mod tui;
mod update;

use link::Link;
use state::{Mode, ServerSettings};
use std::io;
use std::process::ExitCode;
use std::time::Duration;
use system::Service;

const HELP: &str = "\
tunnel: this computer's traffic past network blocks

  tunnel                  a screen in a terminal: what is on, the speed, the log; choose the mode with the arrows
  tunnel dpi              over this computer's own connection, past DPI filters: no server
  tunnel on <link>        all traffic through your server; the link is kept, later `tunnel on` is enough
  tunnel off              back to the normal connection (stops the server too)
  tunnel server [address] makes this computer a server and prints its link; the address is the one clients
                          dial (found by itself when left out)
  tunnel server off       stops the server alone
  tunnel server ssh       a way to the server through this computer's SSH, with a key that can do nothing else
                          (Linux); `ssh off` takes it away
  tunnel server share <ssh port>
                          shares SSH's port with the server, for a router that lets only SSH in: what comes to
                          it from the internet and is not SSH goes to the server (Linux); `share off` undoes it
  tunnel status           what is on, in a line
  tunnel update           installs the latest release, and starts again what was running
  tunnel report           writes tunnel-report.txt here, to send when something does not work: what is on,
                          checks of this network and the last log lines; it holds no keys or tokens
  tunnel remove           removes tunnel and everything it added
  tunnel version          which tunnel this is

What is on when the computer shuts down is on again when it starts: `tunnel off` leaves it off.";

pub use log::say;

fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread().enable_all().build()
}

/// What a service runs: the client in its saved mode, or the server, until `stop` ends.
pub fn run_role(service: Service, stop: impl Future<Output = ()>) -> io::Result<()> {
    runtime()?.block_on(async {
        match service {
            Service::Client => {
                let mode = state::mode().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no mode saved"))?;
                client::run(mode, stop).await
            }
            Service::Server => {
                let settings = ServerSettings::load().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no server settings"))?;
                tokio::select! {
                    served = server::serve(settings) => served,
                    _ = stop => Ok(()),
                }
            }
        }
    })
}

/// Ends on Ctrl+C, or on the stop signal of a Linux service.
async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("signals");
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn foreground(service: Service) -> io::Result<()> {
    log::to(system::log_path(service));
    #[cfg(windows)]
    if system::serve(service) {
        return Ok(());
    }
    run_role(service, stop_signal())
}

pub fn privileged() -> io::Result<()> {
    if system::admin() { Ok(()) } else { Err(system::elevate()) }
}

/// Waits until a service has started, and says why it stopped if it did: the client until its traffic is in the
/// tunnel, the server a moment.
fn settled(service: Service) -> io::Result<()> {
    for waited in 0..150 {
        std::thread::sleep(Duration::from_millis(200));
        if !system::running(service) {
            let words = log::tail(&system::log_path(service), 4);
            return Err(io::Error::other(format!("it stopped:\n{words}")));
        }
        let up = match service {
            Service::Client => state::ready(),
            Service::Server => waited >= 15,
        };
        if up {
            return Ok(());
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "it did not start in 30 seconds"))
}

fn turn_on(mode: Mode, link: Option<&str>) -> io::Result<()> {
    privileged()?;
    system::own_connections_outside();
    let link_given = link;
    if let Some(text) = link {
        let link = Link::parse(text).map_err(io::Error::other)?;
        // A link is tried before anything changes: one that does not work leaves the computer as it is.
        runtime()?.block_on(async {
            let remote = remote::Remote::new(link.clone()).await?;
            remote.check().await
        })
        .map_err(|e| io::Error::new(e.kind(), format!("the server does not take this link ({e}); nothing has changed")))?;
        std::fs::create_dir_all(system::folder())?;
        state::set_link(&link)?;
    }
    let link = match mode {
        Mode::On => Some(state::link().ok_or_else(|| io::Error::other("there is no link yet: tunnel on <link>"))?),
        Mode::Dpi => None,
    };
    if let (Some(link), None) = (&link, link_given) {
        runtime()?
            .block_on(async { remote::Remote::new(link.clone()).await?.check().await })
            .map_err(|e| io::Error::new(e.kind(), format!("the server of the link does not answer ({e}); nothing has changed")))?;
    }
    system::install()?;
    state::set_mode(mode)?;
    system::stop(Service::Client)?;
    state::unready();
    system::start(Service::Client)?;
    settled(Service::Client)?;
    state::set_wanted(state::Wanted { client: Some(mode), ..state::wanted() })?;
    match link {
        Some(link) => println!("● on: everything goes through {}", link.place()),
        None => println!("● dpi: everything goes past the filter, over this computer's own connection"),
    }
    Ok(())
}

fn turn_off() -> io::Result<()> {
    privileged()?;
    system::stop(Service::Client)?;
    system::stop(Service::Server)?;
    // Whatever a client that did not end well left behind.
    system::cleanup();
    state::set_wanted(state::Wanted::default())?;
    println!("○ off");
    Ok(())
}

/// Makes a way to the server through this computer's SSH, or takes it away: the links' own key, which may only reach
/// the server, inside (`system::allow_ssh_key`).
fn through_ssh(on: bool) -> io::Result<()> {
    privileged()?;
    let mut settings = ServerSettings::load().ok_or_else(|| io::Error::other("there is no server here yet: tunnel server"))?;
    if let Some((_, user)) = settings.ssh.take() {
        system::disallow_ssh_key(&user);
    }
    if on {
        let (port, user) = system::ssh_door(settings.port).map_err(|why| io::Error::other(format!("no way through SSH: {why}")))?;
        system::allow_ssh_key(&user, &settings.ssh_key_line())?;
        settings.ssh = Some((port, user));
    }
    settings.save()?;
    match settings.ssh_link() {
        Some(link) => println!("● a way through SSH's port {}:\n\n  {link}\n", settings.ssh.as_ref().map(|s| s.0).unwrap_or_default()),
        None => println!("○ no way through SSH"),
    }
    Ok(())
}

/// Shares SSH's port with the server, for a router that lets only SSH in: what comes to that port from the internet
/// and begins as TLS is the server's, the rest goes on to SSH.
fn share(port: Option<u16>) -> io::Result<()> {
    privileged()?;
    let mut settings = ServerSettings::load().ok_or_else(|| io::Error::other("there is no server here yet: tunnel server"))?;
    if let Some(port) = port
        && !system::ssh_answers(port)
    {
        return Err(io::Error::other(format!("SSH does not answer on port {port} here: only SSH's port is shared")));
    }
    settings.share = port;
    settings.save()?;
    system::install()?;
    if system::running(Service::Server) {
        system::start(Service::Server)?;
        settled(Service::Server)?;
    }
    match settings.shared_link() {
        Some(link) => println!("● SSH's port {} is shared with the server: what is not SSH comes to the server\n\nThe link through it:\n\n  {link}\n", settings.share.unwrap_or_default()),
        None => println!("○ SSH's port is SSH's alone"),
    }
    Ok(())
}

fn server_off() -> io::Result<()> {
    privileged()?;
    system::stop(Service::Server)?;
    if let Some((_, user)) = ServerSettings::load().and_then(|s| s.ssh) {
        system::disallow_ssh_key(&user);
    }
    state::set_wanted(state::Wanted { server: false, ..state::wanted() })?;
    println!("○ server off");
    Ok(())
}

/// When the computer starts: the network is given back from a tunnel that did not end well, and what the person left
/// on comes on again.
fn start_up() -> io::Result<()> {
    system::cleanup();
    let wanted = state::wanted();
    if let Some(mode) = wanted.client {
        state::set_mode(mode)?;
        system::start_soon(Service::Client)?;
    }
    if wanted.server {
        system::start_soon(Service::Server)?;
    }
    Ok(())
}

fn status() -> io::Result<()> {
    if system::running(Service::Client) {
        match (state::mode(), state::link()) {
            (Some(Mode::Dpi), _) => println!("● dpi"),
            (_, Some(link)) => println!("● on: through {}", link.place()),
            _ => println!("● on"),
        }
    } else {
        println!("○ off");
    }
    if system::running(Service::Server) {
        match ServerSettings::load() {
            Some(settings) => println!("● server on port {}", settings.port),
            None => println!("● server"),
        }
    }
    Ok(())
}

/// The address the internet sees this computer at, as Cloudflare tells it.
async fn public_address() -> io::Result<String> {
    let tcp = net::tcp("1.1.1.1:443".parse().unwrap()).await?;
    let name = rustls::pki_types::ServerName::IpAddress(std::net::Ipv4Addr::new(1, 1, 1, 1).into());
    let tls = tokio_rustls::TlsConnector::from(tls::public()).connect(name, tcp).await?;
    let (send, connection) = h2::client::handshake(tls).await.map_err(io::Error::other)?;
    tokio::spawn(connection);
    let mut send = send.ready().await.map_err(io::Error::other)?;
    let (answer, _) = send.send_request(http::Request::get("https://1.1.1.1/cdn-cgi/trace").body(()).unwrap(), true).map_err(io::Error::other)?;
    let body = h2io::read_body(answer.await.map_err(io::Error::other)?.into_body(), 4096).await?;
    let text = String::from_utf8_lossy(&body);
    text.lines().find_map(|l| l.strip_prefix("ip=")).map(str::to_string).ok_or_else(|| io::Error::other("no address in the answer"))
}

fn private(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => ip.is_private() || ip.is_link_local() || ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64,
        std::net::IpAddr::V6(ip) => (ip.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn make_server(address: Option<&str>) -> io::Result<()> {
    privileged()?;
    let rt = runtime()?;
    let mut settings = match ServerSettings::load() {
        Some(settings) => settings,
        None => {
            let found = match address {
                Some(address) => address.to_string(),
                None => rt
                    .block_on(async { tokio::time::timeout(Duration::from_secs(10), public_address()).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))? })
                    .map_err(|e| io::Error::new(e.kind(), format!("could not find this computer's address ({e}): give it, tunnel server <address>")))?,
            };
            ServerSettings::new(found, 443).map_err(io::Error::other)?
        }
    };
    if let Some(address) = address {
        settings.address = address.to_string();
    }
    if !system::running(Service::Server) {
        rt.block_on(async { server::listen(settings.port).map(drop) }).map_err(|e| io::Error::new(e.kind(), format!("port {} cannot be used: {e}", settings.port)))?;
    }
    system::install()?;
    settings.save()?;
    if let Some((_, user)) = &settings.ssh {
        system::allow_ssh_key(user, &settings.ssh_key_line())?;
    }
    system::open_port(settings.port)?;
    system::start(Service::Server)?;
    settled(Service::Server)?;
    state::set_wanted(state::Wanted { server: true, ..state::wanted() })?;
    println!("● server on port {}\n\nThe link, for `tunnel on` on the computers that use this server:\n\n  {}\n", settings.port, settings.link());
    if let Some(link) = settings.shared_link() {
        println!("Through SSH's port {}, which the server shares:\n\n  {link}\n", settings.share.unwrap_or_default());
    }
    if let (Some(link), Some((port, _))) = (settings.ssh_link(), &settings.ssh) {
        println!("Through SSH, when only SSH's port {port} reaches this computer:\n\n  {link}\n");
    }
    if let Some(local) = net::local_address()
        && private(local) {
            println!("This computer is behind a router: on the router, forward TCP port {} to {local}.", settings.port);
        }
    Ok(())
}

fn report() -> io::Result<()> {
    privileged()?;
    system::own_connections_outside();
    let path = report::write()?;
    println!("written: {}\nSend this file; it holds no keys or tokens.", path.display());
    Ok(())
}

fn remove() -> io::Result<()> {
    privileged()?;
    let settings = ServerSettings::load();
    if let Some((_, user)) = settings.as_ref().and_then(|s| s.ssh.clone()) {
        system::disallow_ssh_key(&user);
    }
    system::remove(settings.map(|s| s.port))?;
    println!("tunnel is removed, and everything it added");
    Ok(())
}

/// An elevated run of a command started without the rights (Windows) sends its answer to the first run.
#[cfg(windows)]
fn answering(mut args: Vec<String>) -> Vec<String> {
    if args.first().map(String::as_str) == Some(system::ANSWER_TO) && args.len() >= 2 {
        system::answer_to(std::path::Path::new(&args[1]));
        args.drain(..2);
    }
    args
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(windows)]
    let args = answering(args);
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match words.as_slice() {
        [] if std::io::IsTerminal::is_terminal(&std::io::stdout()) => tui::run(),
        [] | ["status"] => status(),
        ["dpi"] => turn_on(Mode::Dpi, None),
        ["on"] => turn_on(Mode::On, None),
        ["on", link] => turn_on(Mode::On, Some(link)),
        ["off"] => turn_off(),
        ["server"] => make_server(None),
        ["server", "off"] => server_off(),
        ["server", "ssh"] => through_ssh(true),
        ["server", "ssh", "off"] => through_ssh(false),
        ["server", "share", "off"] => share(None),
        ["server", "share", port] => match port.parse() {
            Ok(port) => share(Some(port)),
            Err(_) => Err(io::Error::other(format!("not a port: {port}"))),
        },
        ["server", address] => make_server(Some(address)),
        ["report"] => report(),
        ["remove"] => remove(),
        ["run", "client"] => foreground(Service::Client),
        ["run", "server"] => foreground(Service::Server),
        ["run", "cleanup"] => {
            system::cleanup();
            Ok(())
        }
        ["run", "start-up"] => start_up(),
        ["run", "server-cleanup"] => {
            system::unshare();
            Ok(())
        }
        ["update"] => update::run(),
        ["version" | "--version"] => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        ["help" | "-h" | "--help"] => {
            println!("{HELP}");
            Ok(())
        }
        _ => Err(io::Error::other(format!("no such command: tunnel {}\n\n{HELP}", words.join(" ")))),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tunnel: {e}");
            ExitCode::FAILURE
        }
    }
}
