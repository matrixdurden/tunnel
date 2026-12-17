//! The services' log: one file for each (`system::log_path`), kept from one start to the next. When it grows past a
//! megabyte it becomes the old file and a new one begins, so a log holds at most the last two megabytes.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MOST: u64 = 1 << 20;

struct Log {
    path: PathBuf,
    file: File,
    size: u64,
}

static LOG: OnceLock<Mutex<Log>> = OnceLock::new();
static QUIET: AtomicBool = AtomicBool::new(false);

fn old(path: &Path) -> PathBuf {
    path.with_extension("old.log")
}

fn open(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

/// Writes a line, with the time, to the service's file, or to standard error outside a service.
pub fn say(line: &str) {
    let line = format!("{} {line}\n", now());
    let Some(log) = LOG.get() else {
        if !QUIET.load(Ordering::Relaxed) {
            eprint!("{line}");
        }
        return;
    };
    let mut log = log.lock().unwrap();
    if log.size + line.len() as u64 > MOST {
        let _ = fs::rename(&log.path, old(&log.path));
        if let Ok(file) = open(&log.path) {
            log.file = file;
            log.size = 0;
        }
    }
    if log.file.write_all(line.as_bytes()).is_ok() {
        log.size += line.len() as u64;
    }
}

/// Outside a service, lines go nowhere from now on: for a command that writes what it finds itself, as the report.
pub fn quiet() {
    QUIET.store(true, Ordering::Relaxed);
}

/// Sends the log to the service's file from now on; a crash writes its reason there too.
pub fn to(path: PathBuf) {
    std::panic::set_hook(Box::new(|info| say(&format!("crashed: {info}"))));
    if let Some(folder) = path.parent() {
        let _ = fs::create_dir_all(folder);
    }
    let Ok(file) = open(&path) else { return };
    let size = file.metadata().map(|m| m.len()).unwrap_or(0);
    // What the runtime itself writes before it stops a program (a fatal error) goes to the same file.
    if let Ok(errors) = file.try_clone() {
        errors_to(errors);
    }
    let _ = LOG.set(Mutex::new(Log { path, file, size }));
}

#[cfg(unix)]
fn errors_to(file: File) {
    use std::os::fd::IntoRawFd;
    unsafe { libc::dup2(file.into_raw_fd(), 2) };
}

#[cfg(windows)]
fn errors_to(file: File) {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, SetStdHandle};
    unsafe { SetStdHandle(STD_ERROR_HANDLE, file.into_raw_handle() as _) };
}

/// The last lines of a service's log, the old file's included.
pub fn tail(path: &Path, lines: usize) -> String {
    let text = fs::read_to_string(old(path)).unwrap_or_default() + &fs::read_to_string(path).unwrap_or_default();
    let all: Vec<&str> = text.lines().collect();
    all[all.len().saturating_sub(lines)..].join("\n")
}

/// The time now, in UTC: `2026-12-16 09:30:00Z`.
pub fn now() -> String {
    let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let (days, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // The civil date of a day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z", rest / 3600, rest % 3600 / 60, rest % 60)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_time_is_written_as_a_date() {
        let now = super::now();
        assert_eq!(now.len(), 20, "{now}");
        assert!(now.starts_with("20") && now.ends_with('Z'));
    }
}
