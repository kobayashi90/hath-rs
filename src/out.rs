//! Simple logging, ported from Out.java.
//!
//! Console gets INFO+; the log files (log_out / log_err in the log dir) get
//! everything including debug, with ISO-8601 timestamps, matching the shape of
//! the original logger.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEBUG: u8 = 1;
pub const INFO: u8 = 2;
pub const WARNING: u8 = 4;
pub const ERROR: u8 = 8;

struct Loggers {
    out: Option<File>,
    err: Option<File>,
}

static LOGGERS: Mutex<Option<Loggers>> = Mutex::new(None);
static WRITE_LOGS: AtomicBool = AtomicBool::new(false);
static STARTED: AtomicBool = AtomicBool::new(false);

fn iso8601_now() -> String {
    // ISO 8601, UTC, seconds resolution; no chrono dependency needed
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86400;
    let rem = secs % 86400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days as i64);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, mo, d, h, m, s)
}

/// Howard Hinnant's civil_from_days algorithm
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn start_loggers(log_dir: &PathBuf, disable_logs: bool) {
    let mut guard = LOGGERS.lock().unwrap();

    // rotate old logs, mirroring the original startLogger()
    let err_path = log_dir.join("log_err");
    let _ = std::fs::remove_file(err_path.with_extension("old"));
    let _ = std::fs::rename(&err_path, err_path.with_extension("old"));

    let out_path = log_dir.join("log_out");
    if !disable_logs {
        let _ = std::fs::remove_file(out_path.with_extension("old"));
        let _ = std::fs::rename(&out_path, out_path.with_extension("old"));
    }

    let open = |p: &PathBuf| -> Option<File> {
        OpenOptions::new().create(true).append(true).open(p).ok()
    };

    let err = open(&err_path);
    let out = if disable_logs { None } else { open(&out_path) };

    WRITE_LOGS.store(out.is_some(), Ordering::SeqCst);
    *guard = Some(Loggers { out, err });
    STARTED.store(true, Ordering::SeqCst);
}

pub fn flush_logs() {
    if let Some(Loggers { out, err }) = LOGGERS.lock().unwrap().as_mut() {
        let _ = out.as_mut().map(|f| f.flush());
        let _ = err.as_mut().map(|f| f.flush());
    }
}

pub fn disable_logging() {
    if WRITE_LOGS.swap(false, Ordering::SeqCst) {
        info("Logging ended.");
        flush_logs();
        if let Some(Loggers { out, .. }) = LOGGERS.lock().unwrap().as_mut() {
            *out = None;
        }
    }
}

fn stamp() -> String {
    format!("{} ", iso8601_now())
}

fn emit(level: u8, msg: &str) {
    let tag = match level {
        DEBUG => "DEBUG",
        INFO => "INFO",
        WARNING => "WARNING",
        _ => "ERROR",
    };

    // console: INFO and above (mirrors the original's console behavior)
    if level >= INFO {
        eprintln!("[{}] {}", tag, msg);
    }

    // log files: everything, if started and enabled
    if STARTED.load(Ordering::SeqCst) {
        let ts = stamp();
        let mut guard = LOGGERS.lock().unwrap();
        if let Some(Loggers { out, err }) = guard.as_mut() {
            let line = format!("{}[{}] {}\n", ts, tag, msg);
            if WRITE_LOGS.load(Ordering::SeqCst) {
                if let Some(f) = out.as_mut() {
                    let _ = f.write_all(line.as_bytes());
                }
            }
            if level >= WARNING {
                if let Some(f) = err.as_mut() {
                    let _ = f.write_all(line.as_bytes());
                }
            }
        }
    }
}

pub fn debug(msg: &str) {
    emit(DEBUG, msg);
}

pub fn info(msg: &str) {
    emit(INFO, msg);
}

pub fn warning(msg: &str) {
    emit(WARNING, msg);
}

pub fn error(msg: &str) {
    emit(ERROR, msg);
}
