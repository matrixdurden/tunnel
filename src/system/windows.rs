//! Windows: a Wintun interface, two half routes that send everything into it, the program's own sockets bound to the
//! interface of the default route (`net::set_way_out`), a name resolution policy (NRPT) that sends every DNS
//! question to the tunnel, Windows services, and a Windows Firewall rule.

use super::{ADDRESS, CLIENT, DNS, MTU, NAME, NETMASK, SERVER, Service};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

/// Wintun, the interface's driver (wintun.net), carried inside the program and put beside it when it is installed.
#[cfg(target_arch = "x86_64")]
const WINTUN: &[u8] = include_bytes!("../../wintun/bin/amd64/wintun.dll");
#[cfg(target_arch = "aarch64")]
const WINTUN: &[u8] = include_bytes!("../../wintun/bin/arm64/wintun.dll");

const WINTUN_LICENSE: &str = include_str!("../../wintun/LICENSE.txt");

/// The interface's identity, the same each time, so Windows keeps one network profile for it.
const GUID: u128 = 0x7475_6e6e_656c_4000_8000_0000_0000_0001;

pub fn folder() -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into())).join(NAME)
}

fn program_folder() -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramFiles").unwrap_or_else(|| "C:\\Program Files".into())).join(NAME)
}

fn binary() -> PathBuf {
    program_folder().join("tunnel.exe")
}

fn run(program: &str, args: &[&str]) -> io::Result<()> {
    let out = Command::new(program).args(args).stdin(Stdio::null()).output().map_err(|e| io::Error::new(e.kind(), format!("{program}: {e}")))?;
    if out.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&out.stdout).trim().to_string() + String::from_utf8_lossy(&out.stderr).trim();
    Err(io::Error::other(format!("{program} {}: {said}", args.join(" "))))
}

/// The task that gives the network back when the computer starts.
const AT_START: &str = "tunnel-cleanup";

/// A script whose output comes as UTF-8: Windows PowerShell otherwise writes to a pipe in the console's code page
/// (857 on a Turkish Windows), and the names of interfaces and its messages come out broken.
fn in_utf8(script: &str) -> String {
    format!("try {{ [Console]::OutputEncoding = New-Object Text.UTF8Encoding $false }} catch {{}}; {script}")
}

fn powershell(script: &str) -> io::Result<()> {
    run("powershell", &["-NoProfile", "-NonInteractive", "-Command", &in_utf8(script)])
}

pub fn tunnel_device() -> io::Result<tun::AsyncDevice> {
    let mut config = tun::Configuration::default();
    let wintun = std::env::current_exe()?.with_file_name("wintun.dll");
    config.tun_name(NAME).address(ADDRESS).netmask(NETMASK).mtu(MTU).metric(1).up();
    config.platform_config(|p| {
        p.device_guid(GUID);
        p.wintun_file(wintun.as_os_str());
        p.dns_servers(&[DNS.into()]);
    });
    tun::create_as_async(&config).map_err(|e| io::Error::other(format!("the tunnel's interface: {e}")))
}

/// The interface Windows sends internet traffic by: the one of its best default route. The tunnel's own routes are
/// two halves, never a default route, so the answer is the same while the tunnel is on as before it.
fn way_out() -> io::Result<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW};
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let done = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    if done != 0 {
        return Err(io::Error::from_raw_os_error(done as i32));
    }
    let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize) };
    // A route's cost is its own metric and its interface's, as Windows counts it.
    let mut best: Option<(u32, u32)> = None;
    for row in rows {
        let default = row.DestinationPrefix.PrefixLength == 0 && unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr } == 0;
        if !default {
            continue;
        }
        let mut interface = MIB_IPINTERFACE_ROW { Family: AF_INET, InterfaceLuid: row.InterfaceLuid, ..Default::default() };
        if unsafe { GetIpInterfaceEntry(&mut interface) } != 0 || interface.Connected == 0 {
            continue;
        }
        let cost = row.Metric.saturating_add(interface.Metric);
        if best.is_none_or(|(least, _)| cost < least) {
            best = Some((cost, row.InterfaceIndex));
        }
    }
    unsafe { FreeMibTable(table as *const _) };
    best.map(|(_, index)| index).ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no network has a way to the internet"))
}

/// Whether a connection of the program's own that found no way to its network can be tried again: the computer may
/// have moved to another network (Wi-Fi again, a cable, after sleep) since the way out was chosen (`used`). The way
/// out is looked for anew; a connection that failed by another way out than today's is tried again too.
pub fn moved(used: u32, e: &io::Error) -> bool {
    use windows_sys::Win32::Networking::WinSock::{WSAEHOSTUNREACH, WSAENETUNREACH};
    if !matches!(e.raw_os_error(), Some(WSAENETUNREACH | WSAEHOSTUNREACH)) {
        return false;
    }
    if crate::net::way_out() == used
        && let Ok(index) = way_out()
        && index != used
    {
        crate::net::set_way_out(index);
        let _ = crate::state::set_way_out(index);
        crate::say(&format!("the network changed: out by interface {index} now"));
    }
    crate::net::way_out() != used
}

/// The script that gives the network back: the routes and the DNS policy of the tunnel, whichever are there. Each
/// PowerShell takes seconds to start, so the network is taken and given back in one each.
fn giving_back() -> String {
    format!(
        "Get-NetRoute -DestinationPrefix 0.0.0.0/1,128.0.0.0/1 -ErrorAction SilentlyContinue | Where-Object InterfaceAlias -eq '{NAME}' | Remove-NetRoute -Confirm:$false; \
         Get-DnsClientNrptRule | Where-Object Comment -eq '{CLIENT}' | Remove-DnsClientNrptRule -Force; \
         Clear-DnsClientCache"
    )
}

/// The computer's network while the tunnel is on; dropping it gives the network back.
pub struct Network;

impl Network {
    pub fn take() -> io::Result<Network> {
        // When the computer has just started there may be no way out yet: it is looked for a minute and a half.
        let mut tries = 0;
        let index = loop {
            match way_out() {
                Ok(index) => break index,
                Err(e) if tries >= 45 => return Err(e),
                Err(_) => tries += 1,
            }
            std::thread::sleep(Duration::from_secs(2));
        };
        crate::net::set_way_out(index);
        crate::state::set_way_out(index)?;
        let network = Network;
        powershell(&format!(
            "$ErrorActionPreference = 'Stop'; {}; \
             $index = (Get-NetAdapter -Name '{NAME}').ifIndex; \
             foreach ($half in '0.0.0.0/1','128.0.0.0/1') {{ New-NetRoute -DestinationPrefix $half -InterfaceIndex $index -NextHop 0.0.0.0 -RouteMetric 1 -PolicyStore ActiveStore | Out-Null }}; \
             Add-DnsClientNrptRule -Namespace '.' -NameServers '{DNS}' -Comment '{CLIENT}' | Out-Null; \
             Clear-DnsClientCache",
            giving_back()
        ))?;
        Ok(network)
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        cleanup();
    }
}

/// Undoes whatever the tunnel did to the network: the routes (which also go with the interface) and the DNS policy.
pub fn cleanup() {
    crate::state::unready();
    let _ = powershell(&giving_back());
}

/// Sharing SSH's port is a Linux server's.
pub struct SharedDoor;

impl SharedDoor {
    pub fn open(_ssh: u16, _server: u16) -> io::Result<SharedDoor> {
        Err(io::Error::other("sharing SSH's port is made on Linux"))
    }
}

pub fn unshare() {}

pub fn ssh_answers(_port: u16) -> bool {
    false
}

/// The way through SSH is made on a Linux server, with OpenSSH.
pub fn ssh_door(_port: u16) -> Result<(u16, String), String> {
    Err("a way through SSH is made on Linux".into())
}

pub fn allow_ssh_key(_user: &str, _line: &str) -> io::Result<()> {
    Ok(())
}

pub fn disallow_ssh_key(_user: &str) {}

/// Sends this command's own connections out the way the client's go, while the client runs: past the tunnel.
pub fn own_connections_outside() {
    if running(Service::Client)
        && let Some(index) = crate::state::way_out()
    {
        crate::net::set_way_out(index);
    }
}

pub fn admin() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

/// Runs this same command again as administrator, asking with Windows' own prompt, and shows what it writes here;
/// exits with its exit code. Returns only if that cannot be done.
pub fn elevate() -> io::Error {
    match run_as_administrator() {
        Ok(code) => std::process::exit(code),
        Err(e) => e,
    }
}

/// The option an elevated run writes its answer to a file with: it has its own hidden console, not this one.
pub const ANSWER_TO: &str = "--answer-to";

fn run_as_administrator() -> io::Result<i32> {
    use std::io::{Read, Seek, SeekFrom, Write};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_CANCELLED};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
    let wide = |s: &std::ffi::OsStr| -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        s.encode_wide().chain([0]).collect()
    };
    let answer = std::env::temp_dir().join(format!("tunnel-answer-{}.txt", std::process::id()));
    fs::write(&answer, b"")?;
    let quote = |s: &str| format!("\"{}\"", s.replace('"', "\\\""));
    let mut parameters = vec![ANSWER_TO.to_string(), quote(&answer.display().to_string())];
    parameters.extend(std::env::args().skip(1).map(|a| quote(&a)));
    let (exe, here) = (std::env::current_exe()?, std::env::current_dir()?);
    let (verb, file, parameters, directory) = (wide("runas".as_ref()), wide(exe.as_os_str()), wide(parameters.join(" ").as_ref()), wide(here.as_os_str()));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: parameters.as_ptr(),
        lpDirectory: directory.as_ptr(),
        nShow: 0, // hidden: what it writes comes here
        ..Default::default()
    };
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let e = io::Error::last_os_error();
        let _ = fs::remove_file(&answer);
        return Err(if e.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            io::Error::new(io::ErrorKind::PermissionDenied, "it needs administrator permission, which was not given; nothing has changed")
        } else {
            e
        });
    }
    // What the elevated run writes, shown here as it comes.
    let mut file = fs::File::open(&answer)?;
    let mut shown = 0u64;
    let mut show = |file: &mut fs::File| {
        let mut new = Vec::new();
        if file.seek(SeekFrom::Start(shown)).is_ok() && file.read_to_end(&mut new).is_ok() {
            shown += new.len() as u64;
            let _ = io::stdout().write_all(&new);
            let _ = io::stdout().flush();
        }
    };
    while unsafe { WaitForSingleObject(info.hProcess, 100) } != 0 {
        show(&mut file);
    }
    show(&mut file);
    let mut code = 1u32;
    unsafe {
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
    }
    drop(file);
    let _ = fs::remove_file(&answer);
    Ok(code as i32)
}

/// In the elevated run: what it writes goes to the file the first run shows.
pub fn answer_to(path: &std::path::Path) {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle};
    let Ok(file) = fs::OpenOptions::new().append(true).open(path) else { return };
    let Ok(second) = file.try_clone() else { return };
    unsafe {
        SetStdHandle(STD_OUTPUT_HANDLE, file.into_raw_handle() as _);
        SetStdHandle(STD_ERROR_HANDLE, second.into_raw_handle() as _);
    }
}

/// Where a report goes when the command runs in a system folder (an administrator's terminal opens in System32): the
/// person's desktop.
pub fn report_folder(here: PathBuf) -> PathBuf {
    let system = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| "C:\\Windows".into());
    if !here.to_string_lossy().to_lowercase().starts_with(&system.to_string_lossy().to_lowercase()) {
        return here;
    }
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from).unwrap_or(here);
    let desktop = home.join("Desktop");
    if desktop.is_dir() { desktop } else { home }
}

/// A service manager's error with what was being done and Windows' own reason.
fn failed(what: String) -> impl FnOnce(windows_service::Error) -> io::Error {
    move |e| match e {
        windows_service::Error::Winapi(e) => io::Error::new(e.kind(), format!("{what}: {e}")),
        e => io::Error::other(format!("{what}: {e}")),
    }
}

fn manager(access: ServiceManagerAccess) -> io::Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, access).map_err(failed("the service manager".into()))
}

pub fn install() -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let target = binary();
    fs::create_dir_all(program_folder())?;
    if fs::canonicalize(&exe).ok() != fs::canonicalize(&target).ok() {
        for service in [Service::Client, Service::Server] {
            let _ = stop(service);
        }
        // A service that has just stopped holds its program a moment longer, until its process has exited.
        let mut tries = 0;
        while let Err(e) = fs::copy(&exe, &target) {
            tries += 1;
            if tries == 50 || e.raw_os_error() != Some(32) {
                return Err(e);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let wintun = program_folder().join("wintun.dll");
    if fs::read(&wintun).ok().as_deref() != Some(WINTUN) {
        fs::write(&wintun, WINTUN)?;
    }
    fs::write(program_folder().join("wintun-LICENSE.txt"), WINTUN_LICENSE)?;
    // The PATH this terminal has is read quickly; a PowerShell is started only when the folder is not on it.
    let folder = program_folder().display().to_string();
    if !std::env::var("PATH").unwrap_or_default().split(';').any(|p| p.eq_ignore_ascii_case(&folder)) {
        powershell(&path_script(true))?;
    }
    // When the computer starts, the network is given back from a tunnel that did not end well (the power went, a
    // shutdown cut short: the DNS policy outlives the interface), and what the person left on comes on again.
    let command = format!("\"{}\" run start-up", target.display());
    run("schtasks", &["/create", "/tn", AT_START, "/sc", "onstart", "/ru", "SYSTEM", "/rl", "HIGHEST", "/tr", &command, "/f"])?;
    // Programs that an update put aside, now that nothing runs them.
    for entry in fs::read_dir(program_folder())?.flatten() {
        if entry.file_name().to_string_lossy().starts_with("tunnel.old-") {
            let _ = fs::remove_file(entry.path());
        }
    }
    let manager = manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    for (service, role, shown) in [(Service::Client, "client", "tunnel client"), (Service::Server, "server", "tunnel server")] {
        let name = service.name();
        if let Ok(existing) = manager.open_service(name, ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG | ServiceAccess::START) {
            // A service of this name that runs something else is not tunnel's, and is left alone.
            let config = existing.query_config().map_err(failed(format!("reading the service {name}")))?;
            if !config.executable_path.to_string_lossy().contains(&*target.to_string_lossy()) {
                return Err(io::Error::other(format!("a service named {name} exists and is not tunnel's")));
            }
            recover(&existing, name)?;
            continue;
        }
        let info = ServiceInfo {
            name: OsString::from(service.name()),
            display_name: OsString::from(shown),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::OnDemand,
            error_control: ServiceErrorControl::Normal,
            executable_path: target.clone(),
            launch_arguments: vec![OsString::from("run"), OsString::from(role)],
            dependencies: vec![],
            account_name: None,
            account_password: None,
        };
        let made = manager.create_service(&info, ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG | ServiceAccess::START).map_err(failed(format!("making the service {name}")))?;
        recover(&made, name)?;
    }
    Ok(())
}

/// The script that puts the program's folder on the computer's PATH, so that `tunnel` works in any terminal opened
/// after, or takes it off.
fn path_script(on: bool) -> String {
    let folder = program_folder().display().to_string().replace('\'', "''");
    let kept = format!("$p = [Environment]::GetEnvironmentVariable('Path', 'Machine'); $kept = @(($p -split ';') | Where-Object {{ $_ -and $_ -ne '{folder}' }})");
    if on { format!("{kept}; [Environment]::SetEnvironmentVariable('Path', (($kept + '{folder}') -join ';'), 'Machine')") } else { format!("{kept}; [Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'Machine')") }
}

/// What Windows does when a service fails, crashed or killed: starts it again twice, then runs the cleanup, so a
/// client that cannot run leaves the computer's DNS as it was.
fn recover(service: &windows_service::service::Service, name: &str) -> io::Result<()> {
    use windows_service::service::{ServiceAction, ServiceActionType, ServiceFailureActions, ServiceFailureResetPeriod};
    let after = |action_type, seconds| ServiceAction { action_type, delay: Duration::from_secs(seconds) };
    let actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(600)),
        reboot_msg: None,
        command: Some(OsString::from(format!("\"{}\" run cleanup", binary().display()))),
        actions: Some(vec![after(ServiceActionType::Restart, 2), after(ServiceActionType::Restart, 5), after(ServiceActionType::RunCommand, 0)]),
    };
    service.update_failure_actions(actions).map_err(failed(format!("the recovery of the service {name}")))?;
    service.set_failure_actions_on_non_crash_failures(true).map_err(failed(format!("the recovery of the service {name}")))
}

fn open(service: Service, access: ServiceAccess) -> io::Result<windows_service::service::Service> {
    manager(ServiceManagerAccess::CONNECT)?.open_service(service.name(), access).map_err(failed(format!("the service {}", service.name())))
}

fn wait_for(service: &windows_service::service::Service, state: ServiceState) -> io::Result<()> {
    // A client gives the network back before it stops, which takes seconds.
    for _ in 0..300 {
        if service.query_status().map_err(failed("the state of a service".into()))?.current_state == state {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "the service did not answer"))
}

pub fn start(service: Service) -> io::Result<()> {
    stop(service)?;
    let handle = open(service, ServiceAccess::START | ServiceAccess::QUERY_STATUS)?;
    handle.start::<&str>(&[]).map_err(failed(format!("starting the service {}", service.name())))
}

/// Starts a service; Windows does not wait for it either.
pub fn start_soon(service: Service) -> io::Result<()> {
    start(service)
}

/// Puts a new program in the place of the installed one. A program that runs cannot be overwritten but can be moved:
/// the installed one is moved aside, deleted at the next start of the computer (or at the next install).
pub fn replace_program(program: &[u8]) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};
    let installed = binary();
    let aside = program_folder().join(format!("tunnel.old-{}.exe", std::process::id()));
    if installed.exists() {
        fs::rename(&installed, &aside)?;
        let wide: Vec<u16> = aside.as_os_str().encode_wide().chain([0]).collect();
        unsafe { MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    }
    fs::write(&installed, program)
}

pub fn stop(service: Service) -> io::Result<()> {
    let Ok(handle) = open(service, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS) else { return Ok(()) };
    if handle.query_status().map_err(failed("the state of a service".into()))?.current_state == ServiceState::Stopped {
        return Ok(());
    }
    let _ = handle.stop();
    wait_for(&handle, ServiceState::Stopped)
}

pub fn running(service: Service) -> bool {
    open(service, ServiceAccess::QUERY_STATUS)
        .and_then(|h| h.query_status().map_err(io::Error::other))
        .map(|s| matches!(s.current_state, ServiceState::Running | ServiceState::StartPending))
        .unwrap_or(false)
}

/// A service's log (`log`).
pub fn log_path(service: Service) -> PathBuf {
    folder().join("logs").join(format!("{}.log", service.name()))
}

fn output(program: &str, args: &[&str]) -> String {
    Command::new(program).args(args).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
}

fn powershell_output(script: &str) -> String {
    output("powershell", &["-NoProfile", "-NonInteractive", "-Command", &in_utf8(script)])
}

/// The system, for the report: the edition and its version.
pub fn describe() -> String {
    powershell_output("$o = Get-CimInstance Win32_OperatingSystem; $o.Caption + ' ' + $o.Version").trim().to_string()
}

/// The interfaces, routes and DNS settings, for the report.
pub fn network_state() -> String {
    powershell_output(&format!(
        "'-- interfaces'; Get-NetAdapter | Format-Table Name,InterfaceDescription,Status,ifIndex -AutoSize | Out-String -Width 200; \
         '-- metrics'; Get-NetIPInterface -AddressFamily IPv4 | Sort-Object InterfaceMetric | Format-Table InterfaceAlias,InterfaceMetric -AutoSize | Out-String -Width 200; \
         '-- routes'; Get-NetRoute -AddressFamily IPv4 | Where-Object {{ $_.DestinationPrefix -in '0.0.0.0/0','0.0.0.0/1','128.0.0.0/1' }} | Format-Table DestinationPrefix,InterfaceAlias,NextHop,RouteMetric -AutoSize | Out-String -Width 200; \
         '-- dns servers'; Get-DnsClientServerAddress -AddressFamily IPv4 | Format-Table InterfaceAlias,ServerAddresses -AutoSize | Out-String -Width 200; \
         '-- dns policy'; Get-DnsClientNrptRule | Format-Table Namespace,NameServers,Comment -AutoSize | Out-String -Width 200; \
         '-- firewall'; Get-NetFirewallRule -DisplayName {SERVER} -ErrorAction SilentlyContinue | Format-Table DisplayName,Enabled,Direction,Action -AutoSize | Out-String -Width 200"
    ))
}

/// A file written by an administrator is already the person's on Windows.
pub fn give_to_user(_: &std::path::Path) {}

pub fn open_port(port: u16) -> io::Result<()> {
    close_port(port);
    run("netsh", &["advfirewall", "firewall", "add", "rule", &format!("name={SERVER}"), "dir=in", "action=allow", "protocol=TCP", &format!("localport={port}")])
}

pub fn close_port(_port: u16) {
    let _ = run("netsh", &["advfirewall", "firewall", "delete", "rule", &format!("name={SERVER}")]);
}

pub fn remove(port: Option<u16>) -> io::Result<()> {
    for service in [Service::Client, Service::Server] {
        let _ = stop(service);
        if let Ok(handle) = open(service, ServiceAccess::DELETE) {
            let _ = handle.delete();
        }
    }
    cleanup();
    let _ = run("schtasks", &["/delete", "/tn", AT_START, "/f"]);
    if let Some(port) = port {
        close_port(port);
    }
    if folder().exists() {
        fs::remove_dir_all(folder())?;
    }
    let _ = powershell(&path_script(false));
    // A running program cannot be deleted, but it can be moved: when this program runs from its folder, it moves
    // itself to the temporary folder, where Windows deletes it at the next start, and the folder goes now.
    if program_folder().exists() && fs::remove_dir_all(program_folder()).is_err() {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};
        let moved = std::env::temp_dir().join(format!("tunnel-removed-{}.exe", std::process::id()));
        fs::rename(std::env::current_exe()?, &moved)?;
        fs::remove_dir_all(program_folder())?;
        let wide: Vec<u16> = moved.as_os_str().encode_wide().chain([0]).collect();
        unsafe { MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
    }
    Ok(())
}

// Running as a Windows service: the service manager starts `tunnel run <role>` and talks to it through this.

windows_service::define_windows_service!(ffi_client, client_main);
windows_service::define_windows_service!(ffi_server, server_main);

/// Hands the process to the service manager, which runs the role and stops it; false when not started as a service.
pub fn serve(service: Service) -> bool {
    let started = match service {
        Service::Client => windows_service::service_dispatcher::start(CLIENT, ffi_client),
        Service::Server => windows_service::service_dispatcher::start(SERVER, ffi_server),
    };
    started.is_ok()
}

fn client_main(_: Vec<OsString>) {
    as_service(Service::Client);
}

fn server_main(_: Vec<OsString>) {
    as_service(Service::Server);
}

fn as_service(service: Service) {
    crate::log::to(log_path(service));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let stop_tx = std::sync::Mutex::new(Some(stop_tx));
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(tx) = stop_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(status) = service_control_handler::register(service.name(), handler) else { return };
    let tell = |state, code: u32| {
        let _ = status.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running { ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN } else { ServiceControlAccept::empty() },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        });
    };
    tell(ServiceState::Running, 0);
    let done = crate::run_role(service, async {
        let _ = stop_rx.await;
    });
    if let Err(e) = &done {
        crate::say(&format!("stopped: {e}"));
    }
    tell(ServiceState::Stopped, if done.is_ok() { 0 } else { 1 });
}
