//! Stats.java — counters used by the GUI/CLI readout.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicIsize, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub static CLIENT_RUNNING: AtomicBool = AtomicBool::new(false);
pub static CLIENT_SUSPENDED: AtomicBool = AtomicBool::new(false);
pub static CLIENT_START_TIME: AtomicI64 = AtomicI64::new(0);
pub static FILES_SENT: AtomicU64 = AtomicU64::new(0);
pub static FILES_RCVD: AtomicU64 = AtomicU64::new(0);
pub static BYTES_SENT: AtomicU64 = AtomicU64::new(0);
pub static BYTES_RCVD: AtomicU64 = AtomicU64::new(0);
pub static CACHE_COUNT: AtomicI64 = AtomicI64::new(0);
pub static CACHE_SIZE: AtomicU64 = AtomicU64::new(0);
pub static OPEN_CONNECTIONS: AtomicIsize = AtomicIsize::new(0);
pub static LAST_SERVER_CONTACT: AtomicI64 = AtomicI64::new(0);

/// bytesSentHistory[361] — index 0 is the current 10s window.
pub static BYTES_SENT_HISTORY: std::sync::Mutex<Option<Vec<AtomicU64>>> = std::sync::Mutex::new(None);

pub fn track_bytes_sent_history() {
    let mut guard = BYTES_SENT_HISTORY.lock().unwrap();
    let mut v = Vec::with_capacity(361);
    for _ in 0..361 {
        v.push(AtomicU64::new(0));
    }
    *guard = Some(v);
}

pub fn shift_bytes_sent_history() {
    let mut guard = BYTES_SENT_HISTORY.lock().unwrap();
    if let Some(v) = guard.as_mut() {
        for i in (1..v.len()).rev() {
            v[i].store(v[i - 1].load(Ordering::Relaxed), Ordering::Relaxed);
        }
        v[0].store(0, Ordering::Relaxed);
    }
}

pub fn reset_bytes_sent_history() {
    let guard = BYTES_SENT_HISTORY.lock().unwrap();
    if let Some(v) = guard.as_ref() {
        for x in v {
            x.store(0, Ordering::Relaxed);
        }
    }
}

pub fn program_started() {
    let now = now_millis();
    CLIENT_START_TIME.store(now, Ordering::SeqCst);
    CLIENT_RUNNING.store(true, Ordering::SeqCst);
    set_program_status("Running");
}

pub fn program_suspended() {
    CLIENT_SUSPENDED.store(true, Ordering::SeqCst);
    set_program_status("Suspended");
}

pub fn program_resumed() {
    CLIENT_SUSPENDED.store(false, Ordering::SeqCst);
    set_program_status("Running");
}

pub fn server_contact() {
    LAST_SERVER_CONTACT.store(now_millis() / 1000, Ordering::SeqCst);
}

pub fn file_sent() {
    FILES_SENT.fetch_add(1, Ordering::Relaxed);
}

pub fn file_rcvd() {
    FILES_RCVD.fetch_add(1, Ordering::Relaxed);
}

pub fn bytes_sent(b: u64) {
    if CLIENT_RUNNING.load(Ordering::Relaxed) {
        BYTES_SENT.fetch_add(b, Ordering::Relaxed);
        if let Some(v) = BYTES_SENT_HISTORY.lock().unwrap().as_ref() {
            v[0].fetch_add(b, Ordering::Relaxed);
        }
    }
}

pub fn bytes_rcvd(b: u64) {
    if CLIENT_RUNNING.load(Ordering::Relaxed) {
        BYTES_RCVD.fetch_add(b, Ordering::Relaxed);
    }
}

pub fn set_program_status(s: &str) {
    PROGRAM_STATUS.lock().unwrap().replace_range(.., s);
}

pub fn get_program_status() -> String {
    PROGRAM_STATUS.lock().unwrap().clone()
}

pub static PROGRAM_STATUS: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

pub fn set_cache_count(count: i64) {
    CACHE_COUNT.store(count, Ordering::Relaxed);
}

pub fn set_cache_size(size: u64) {
    CACHE_SIZE.store(size, Ordering::Relaxed);
}

pub fn set_open_connections(conns: isize) {
    OPEN_CONNECTIONS.store(conns, Ordering::Relaxed);
}

pub fn get_open_connections() -> isize {
    OPEN_CONNECTIONS.load(Ordering::Relaxed)
}

pub fn get_uptime() -> f64 {
    if CLIENT_RUNNING.load(Ordering::Relaxed) {
        let start = CLIENT_START_TIME.load(Ordering::Relaxed);
        if start > 0 {
            return (now_millis() - start) as f64 / 1000.0;
        }
    }
    0.0
}

pub fn get_bytes_sent_per_sec() -> u64 {
    let uptime = get_uptime();
    if uptime > 0.0 {
        (BYTES_SENT.load(Ordering::Relaxed) as f64 / uptime) as u64
    } else {
        0
    }
}

pub fn get_bytes_rcvd_per_sec() -> u64 {
    let uptime = get_uptime();
    if uptime > 0.0 {
        (BYTES_RCVD.load(Ordering::Relaxed) as f64 / uptime) as u64
    } else {
        0
    }
}

pub fn get_cache_free() -> u64 {
    crate::settings::with_read(|s| s.disk_limit_bytes.saturating_sub(CACHE_SIZE.load(Ordering::Relaxed)))
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn reset_stats() {
    CLIENT_RUNNING.store(false, Ordering::SeqCst);
    CLIENT_SUSPENDED.store(false, Ordering::SeqCst);
    CLIENT_START_TIME.store(0, Ordering::SeqCst);
    LAST_SERVER_CONTACT.store(0, Ordering::SeqCst);
    FILES_SENT.store(0, Ordering::SeqCst);
    FILES_RCVD.store(0, Ordering::SeqCst);
    BYTES_SENT.store(0, Ordering::SeqCst);
    BYTES_RCVD.store(0, Ordering::SeqCst);
    CACHE_COUNT.store(0, Ordering::SeqCst);
    CACHE_SIZE.store(0, Ordering::SeqCst);
    set_program_status("Stopped");
    reset_bytes_sent_history();
}
