//! Linux: a TUN interface, policy routing that sends everything but the program's own marked sockets into it (the way
//! WireGuard's `wg-quick` does), DNS through systemd-resolved or `/etc/resolv.conf`, systemd services, and ufw or
//! firewalld when one is on.

use super::{ADDRESS, DNS, MTU, NAME, NETMASK, Service};
use crate::net::MARK;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const BINARY: &str = "/usr/local/bin/tunnel";
const LOGS: &str = "/var/log/tunnel";
/// The rules' priorities: the main table's own routes first, then everything unmarked into the tunnel's table.
const RULE_MAIN: &str = "7400";
const RULE_TUNNEL: &str = "7401";
const RESOLV: &str = "/etc/resolv.conf";
/// The computer's own DNS settings while the tunnel's are in their place: moved aside, or copied.
const SAVED_RESOLV: &str = "resolv.conf.saved";
const COPIED_RESOLV: &str = "resolv.conf.copied";

pub fn folder() -> PathBuf {
    PathBuf::from("/etc/tunnel")
}

/// Runs a command; its failure carries what it wrote.
fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let out = Command::new(program).args(args).stdin(Stdio::null()).output().map_err(|e| io::Error::new(e.kind(), format!("{program}: {e}")))?;
    if out.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&out.stderr);
    Err(io::Error::other(format!("{program} {}: {}", args.join(" "), said.trim())))
}

fn succeeds(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
}

fn output(program: &str, args: &[&str]) -> String {
    Command::new(program).args(args).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
}

pub fn tunnel_device() -> io::Result<tun::AsyncDevice> {
    let mut config = tun::Configuration::default();
    config.tun_name(NAME).address(ADDRESS).netmask(NETMASK).destination(DNS).mtu(MTU).up();
    tun::create_as_async(&config).map_err(|e| io::Error::other(format!("the tunnel's interface: {e}")))
}

fn resolved() -> bool {
    succeeds("systemctl", &["is-active", "--quiet", "systemd-resolved"]) && Path::new("/usr/bin/resolvectl").exists()
}

/// The computer's network while the tunnel is on; dropping it gives the network back.
pub struct Network;

impl Network {
    pub fn take() -> io::Result<Network> {
        cleanup();
        let network = Network;
        let table = MARK.to_string();
        let mark = format!("{MARK:#x}");
        run("ip", &["-4", "rule", "add", "pref", RULE_MAIN, "table", "main", "suppress_prefixlength", "0"])?;
        run("ip", &["-4", "rule", "add", "pref", RULE_TUNNEL, "not", "fwmark", &mark, "table", &table])?;
        run("ip", &["-4", "route", "replace", "default", "dev", NAME, "table", &table])?;
        // Answers to connections that came in from outside leave the way they came, not into the tunnel.
        let rules = format!(
            "table inet {NAME} {{\n\
             chain in {{ type filter hook prerouting priority mangle; policy accept; iifname != \"{NAME}\" ct state new ct mark set {mark}; }}\n\
             chain out {{ type route hook output priority mangle; policy accept; ct mark {mark} meta mark set {mark}; }}\n\
             }}\n"
        );
        if let Err(e) = nft(&rules) {
            crate::say(&format!("connections from outside may not be answered while the tunnel is on: {e}"));
        }
        if resolved() {
            let dns = DNS.to_string();
            run("resolvectl", &["dns", NAME, &dns])?;
            run("resolvectl", &["domain", NAME, "~."])?;
            let _ = run("resolvectl", &["default-route", NAME, "true"]);
            let _ = run("resolvectl", &["flush-caches"]);
        } else {
            fs::create_dir_all(folder())?;
            let ours = format!("# tunnel: the original is in {}\nnameserver {DNS}\n", folder().display());
            // Moved aside, a link stays a link; a file that cannot move (a mount, in a container) is copied.
            if fs::rename(RESOLV, folder().join(SAVED_RESOLV)).is_err() {
                fs::copy(RESOLV, folder().join(COPIED_RESOLV))?;
            }
            fs::write(RESOLV, ours)?;
        }
        Ok(network)
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        cleanup();
    }
}

fn nft(rules: &str) -> io::Result<()> {
    let mut child = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    child.stdin.take().unwrap().write_all(rules.as_bytes())?;
    let out = child.wait_with_output()?;
    if out.status.success() { Ok(()) } else { Err(io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_string())) }
}

/// Undoes whatever the tunnel did to the network, however it ended: run when it stops, after it crashed, and before
/// it starts.
pub fn cleanup() {
    crate::state::unready();
    // Only the tunnel's own rules, as they were written: another rule at the same priority stays.
    let (table, mark) = (MARK.to_string(), format!("{MARK:#x}"));
    while succeeds("ip", &["-4", "rule", "del", "pref", RULE_MAIN, "table", "main", "suppress_prefixlength", "0"]) {}
    while succeeds("ip", &["-4", "rule", "del", "pref", RULE_TUNNEL, "not", "fwmark", &mark, "table", &table]) {}
    let _ = run("ip", &["-4", "route", "flush", "table", &table]);
    let _ = run("nft", &["delete", "table", "inet", NAME]);
    let (saved, copied) = (folder().join(SAVED_RESOLV), folder().join(COPIED_RESOLV));
    if saved.exists() {
        let _ = fs::rename(&saved, RESOLV);
    } else if let Ok(original) = fs::read(&copied)
        && fs::write(RESOLV, original).is_ok()
    {
        let _ = fs::remove_file(&copied);
    }
}

fn unit(service: Service) -> String {
    match service {
        Service::Client => format!(
            "[Unit]\nDescription=tunnel: the computer's traffic past network blocks\nAfter=network-online.target\nWants=network-online.target\n\
             StartLimitIntervalSec=60\nStartLimitBurst=3\n\n\
             [Service]\nExecStart={BINARY} run client\nExecStopPost={BINARY} run cleanup\nRestart=on-failure\nRestartSec=2\n"
        ),
        Service::Server => format!(
            "[Unit]\nDescription=tunnel: the server\nAfter=network-online.target\nWants=network-online.target\n\n\
             [Service]\nExecStart={BINARY} run server\nExecStopPost={BINARY} run server-cleanup\nRestart=on-failure\nRestartSec=2\nLimitNOFILE=1048576\n"
        ),
    }
}

/// The unit that runs when the computer starts: it gives the network back from a tunnel that did not end well (the
/// power went), and turns on again what the person left on (`tunnel run start-up`).
const AT_START: &str = "tunnel-cleanup";

fn at_start_unit() -> String {
    format!(
        "[Unit]\nDescription=tunnel: at start, the network given back and what was on turned on again\nAfter=local-fs.target\n\n\
         [Service]\nType=oneshot\nExecStart={BINARY} run start-up\n\n[Install]\nWantedBy=multi-user.target\n"
    )
}

fn at_start_path() -> PathBuf {
    PathBuf::from(format!("/etc/systemd/system/{AT_START}.service"))
}

fn unit_path(service: Service) -> PathBuf {
    PathBuf::from(format!("/etc/systemd/system/{}.service", service.name()))
}

/// Where a report goes when the command runs in the root folder: the person's home.
pub fn report_folder(here: PathBuf) -> PathBuf {
    if here != Path::new("/") {
        return here;
    }
    let home = std::env::var("SUDO_USER").ok().map(|user| PathBuf::from("/home").join(user)).filter(|h| h.is_dir());
    home.or_else(|| std::env::var_os("HOME").map(PathBuf::from)).unwrap_or(here)
}

/// The way into this computer through its SSH, when SSH lets the links' key reach the tunnel's server on `port`:
/// SSH's port and the user (the person who ran sudo). Otherwise why not.
pub fn ssh_door(port: u16) -> Result<(u16, String), String> {
    let settings = output("sshd", &["-T"]);
    if settings.is_empty() {
        return Err("there is no SSH server here".into());
    }
    let value = |name: &str| settings.lines().find_map(|l| l.strip_prefix(&format!("{name} "))).map(str::trim).unwrap_or("");
    let user = std::env::var("SUDO_USER").map_err(|_| "it is made by the person who runs tunnel with sudo")?;
    let allowed = value("allowusers");
    if !allowed.is_empty() && !allowed.split_whitespace().any(|u| u == user) {
        return Err(format!("SSH does not let {user} in"));
    }
    if !matches!(value("allowtcpforwarding"), "yes" | "all" | "local") || value("disableforwarding") == "yes" {
        return Err("SSH does not forward".into());
    }
    let open = value("permitopen");
    if !(open.is_empty() || open == "any" || open.split_whitespace().any(|o| o == "127.0.0.1:*" || o == format!("127.0.0.1:{port}"))) {
        return Err(format!("SSH does not open 127.0.0.1:{port}"));
    }
    let ssh_port = value("port").split_whitespace().next().and_then(|p| p.parse().ok()).ok_or("SSH says no port")?;
    Ok((ssh_port, user))
}

fn keys_file(user: &str) -> PathBuf {
    PathBuf::from(output("getent", &["passwd", user]).split(':').nth(5).unwrap_or("").trim()).join(".ssh/authorized_keys2")
}

/// Lets the links' SSH key in for `user`, in `authorized_keys2`: the file sshd reads beside `authorized_keys`,
/// which stays untouched. The line replaces one of the same name.
pub fn allow_ssh_key(user: &str, line: &str) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let path = keys_file(user);
    let mut lines: Vec<String> = fs::read_to_string(&path).unwrap_or_default().lines().filter(|l| !l.ends_with(&format!(" {}", crate::state::SSH_KEY_NAME))).map(String::from).collect();
    lines.push(line.to_string());
    let next = path.with_extension("next");
    fs::write(&next, lines.join("\n") + "\n")?;
    fs::set_permissions(&next, fs::Permissions::from_mode(0o600))?;
    let owner = format!("{user}:");
    run("chown", &[&owner, &next.to_string_lossy()])?;
    fs::rename(&next, &path)
}

/// Takes the links' SSH key out; the file goes when nothing else is in it.
pub fn disallow_ssh_key(user: &str) {
    let path = keys_file(user);
    let Ok(text) = fs::read_to_string(&path) else { return };
    let kept: Vec<&str> = text.lines().filter(|l| !l.ends_with(&format!(" {}", crate::state::SSH_KEY_NAME))).collect();
    let _ = if kept.iter().all(|l| l.trim().is_empty()) { fs::remove_file(&path) } else { fs::write(&path, kept.join("\n") + "\n") };
}

/// The table that sends what the internet sends to SSH's port to the server instead, while the server shares it.
const SHARE_TABLE: &str = "tunnel_share";

/// SSH's port shared with the server: what comes to it from outside the computer's own networks goes to the server,
/// which gives SSH what is SSH's. Connections already open, and those from the home network, stay as they are.
/// Dropping it, or the server's service stopping however it stops (`run server-cleanup`), gives SSH its port back.
pub struct SharedDoor;

impl SharedDoor {
    pub fn open(ssh: u16, server: u16) -> io::Result<SharedDoor> {
        unshare();
        let rules = format!(
            "table ip {SHARE_TABLE} {{\n\
             chain pre {{ type nat hook prerouting priority dstnat; policy accept; \
             ip saddr != {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16 }} tcp dport {ssh} redirect to :{server}; }}\n\
             }}\n"
        );
        nft(&rules).map_err(|e| io::Error::other(format!("sharing SSH's port: {e}")))?;
        crate::say(&format!("SSH's port {ssh} is shared: what is not SSH comes to the server"));
        Ok(SharedDoor)
    }
}

impl Drop for SharedDoor {
    fn drop(&mut self) {
        unshare();
    }
}

/// Gives SSH its port back.
pub fn unshare() {
    let _ = run("nft", &["delete", "table", "ip", SHARE_TABLE]);
}

/// Whether SSH answers on a port of this computer: what may share it.
pub fn ssh_answers(port: u16) -> bool {
    use std::io::Read;
    let Ok(mut tcp) = std::net::TcpStream::connect_timeout(&(std::net::Ipv4Addr::LOCALHOST, port).into(), std::time::Duration::from_secs(3)) else { return false };
    let _ = tcp.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let mut banner = [0u8; 4];
    tcp.read_exact(&mut banner).is_ok() && &banner == b"SSH-"
}

/// A command's own connections carry the mark already (it runs as root): nothing to do.
pub fn own_connections_outside() {}

/// Whether this runs with the rights the tunnel needs.
pub fn admin() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Runs this same command again with sudo; returns only if that cannot be done.
pub fn elevate() -> io::Error {
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("tunnel"));
    Command::new("sudo").arg(exe).args(std::env::args_os().skip(1)).exec()
}

/// Puts the program where its services run it, and writes the services. Services never start with the computer:
/// they have no `[Install]` section, and only this program starts them.
pub fn install() -> io::Result<()> {
    let exe = std::env::current_exe()?;
    if fs::canonicalize(&exe).ok() != fs::canonicalize(BINARY).ok() {
        use std::os::unix::fs::PermissionsExt;
        let temporary = format!("{BINARY}.new");
        fs::copy(&exe, &temporary)?;
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))?;
        fs::rename(&temporary, BINARY)?;
    }
    for service in [Service::Client, Service::Server] {
        fs::write(unit_path(service), unit(service))?;
    }
    fs::write(at_start_path(), at_start_unit())?;
    run("systemctl", &["daemon-reload"])?;
    run("systemctl", &["enable", "--quiet", AT_START])
}

pub fn start(service: Service) -> io::Result<()> {
    let _ = run("systemctl", &["reset-failed", service.name()]);
    run("systemctl", &["restart", service.name()])
}

/// Starts a service without waiting for it: at start, the client waits for the network.
pub fn start_soon(service: Service) -> io::Result<()> {
    run("systemctl", &["start", "--no-block", service.name()])
}

/// Puts a new program in the place of the installed one; the running one goes on until it is started again.
pub fn replace_program(program: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let temporary = format!("{BINARY}.new");
    fs::write(&temporary, program)?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755))?;
    fs::rename(&temporary, BINARY)
}

pub fn stop(service: Service) -> io::Result<()> {
    if unit_path(service).exists() { run("systemctl", &["stop", service.name()]) } else { Ok(()) }
}

pub fn running(service: Service) -> bool {
    succeeds("systemctl", &["is-active", "--quiet", service.name()])
}

/// A service's log (`log`).
/// Whether a connection of the program's own can be tried again after a change of network: on Linux the mark sends
/// it out whatever the network, so it never needs to.
pub fn moved(_used: u32, _e: &io::Error) -> bool {
    false
}

pub fn log_path(service: Service) -> PathBuf {
    PathBuf::from(LOGS).join(format!("{}.log", service.name()))
}

/// The system, for the report: the distribution and the kernel.
pub fn describe() -> String {
    let release = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let name = release.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or("Linux").trim_matches('"').to_string();
    format!("{name}, kernel {}", output("uname", &["-r"]).trim())
}

/// The routes, rules and DNS settings, for the report.
pub fn network_state() -> String {
    let table = MARK.to_string();
    let mut out = String::new();
    let commands: [(&str, &str, &[&str]); 4] = [
        ("rules", "ip", &["-4", "rule"]),
        ("routes", "ip", &["-4", "route"]),
        ("the tunnel's routes", "ip", &["-4", "route", "show", "table", &table]),
        ("the tunnel's marks", "nft", &["list", "table", "inet", NAME]),
    ];
    for (title, program, args) in commands {
        out += &format!("-- {title}\n{}\n", output(program, args).trim_end());
    }
    out += &format!("-- /etc/resolv.conf\n{}\n", fs::read_to_string(RESOLV).unwrap_or_default().trim_end());
    if resolved() {
        let status: Vec<String> = output("resolvectl", &["status"]).lines().take(30).map(str::to_string).collect();
        out += &format!("-- resolvectl status\n{}\n", status.join("\n"));
    }
    out
}

/// Gives a file written with sudo to the person who ran sudo.
pub fn give_to_user(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let id = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<u32>().ok());
    if let (Some(uid), Some(gid)) = (id("SUDO_UID"), id("SUDO_GID")) {
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap_or_default();
        unsafe { libc::chown(path.as_ptr(), uid, gid) };
    }
}

pub fn open_port(port: u16) -> io::Result<()> {
    let rule = format!("{port}/tcp");
    if output("ufw", &["status"]).contains("Status: active") {
        run("ufw", &["allow", &rule, "comment", NAME])?;
    }
    if succeeds("firewall-cmd", &["--state"]) {
        run("firewall-cmd", &["--permanent", "--add-port", &rule])?;
        run("firewall-cmd", &["--reload"])?;
    }
    Ok(())
}

pub fn close_port(port: u16) {
    let rule = format!("{port}/tcp");
    if output("ufw", &["status"]).contains("Status: active") {
        let _ = run("ufw", &["delete", "allow", &rule]);
    }
    if succeeds("firewall-cmd", &["--state"]) {
        let _ = run("firewall-cmd", &["--permanent", "--remove-port", &rule]);
        let _ = run("firewall-cmd", &["--reload"]);
    }
}

/// Takes away everything the tunnel added: services, the network's changes, the firewall rule, its folder and itself.
pub fn remove(port: Option<u16>) -> io::Result<()> {
    for service in [Service::Client, Service::Server] {
        let _ = stop(service);
        let _ = fs::remove_file(unit_path(service));
    }
    let _ = run("systemctl", &["disable", "--quiet", AT_START]);
    let _ = fs::remove_file(at_start_path());
    let _ = run("systemctl", &["daemon-reload"]);
    cleanup();
    if let Some(port) = port {
        close_port(port);
    }
    if folder().exists() {
        fs::remove_dir_all(folder())?;
    }
    if Path::new(LOGS).exists() {
        fs::remove_dir_all(LOGS)?;
    }
    if Path::new(BINARY).exists() {
        fs::remove_file(BINARY)?;
    }
    Ok(())
}
