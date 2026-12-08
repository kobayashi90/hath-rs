//! HTTPBandwidthMonitor.java — the shared outgoing-traffic throttle.
//!
//! The original runs a sliding window of 50 ticks/second and blocks writers
//! that would exceed the quota for the current tick, the last second, or a
//! 5-tick window. Ported with the same tick math; `wait_for_quota` awaits
//! asynchronously instead of blocking a thread.

use std::sync::Mutex;

const TIME_RESOLUTION: i64 = 50;
const WINDOW_LENGTH: i64 = 5;

struct Inner {
    tick_bytes: Vec<i64>,
    tick_seconds: Vec<i64>,
}

pub struct HTTPBandwidthMonitor {
    inner: Mutex<Inner>,
    bytes_per_tick: f64,
    millis_per_tick: i64,
}

impl HTTPBandwidthMonitor {
    pub fn new() -> Self {
        let throttle = crate::settings::with_read(|s| s.throttle_bytes as f64);
        let bytes_per_tick = (throttle / TIME_RESOLUTION as f64).ceil();
        HTTPBandwidthMonitor {
            inner: Mutex::new(Inner {
                tick_bytes: vec![0; TIME_RESOLUTION as usize],
                tick_seconds: vec![0; TIME_RESOLUTION as usize],
            }),
            bytes_per_tick,
            millis_per_tick: 1000 / TIME_RESOLUTION,
        }
    }

    /// Returns true while quota is exhausted (caller should wait and retry).
    pub(crate) fn would_exceed(&self, now: i64, bytecount: i64) -> bool {
        let mut inner = self.inner.lock().unwrap();

        let epoch_seconds = now / 1000;
        let current_tick = (now - epoch_seconds * 1000) / self.millis_per_tick;
        let current_second = epoch_seconds;

        let mut bytes_this_tick = 0i64;
        let mut bytes_last_window = 0i64;
        let mut bytes_last_second = 0i64;

        let mut tick_counter = current_tick - TIME_RESOLUTION;

        while {
            tick_counter += 1;
            tick_counter <= current_tick
        } {
            let tick_index = if tick_counter < 0 {
                (TIME_RESOLUTION + tick_counter) as usize
            } else {
                tick_counter as usize
            };
            let valid_second = if tick_counter < 0 { current_second - 1 } else { current_second };

            if inner.tick_seconds[tick_index] == valid_second {
                if tick_counter == current_tick {
                    bytes_this_tick += inner.tick_bytes[tick_index];
                } else {
                    if tick_counter >= current_tick - WINDOW_LENGTH {
                        bytes_last_window += inner.tick_bytes[tick_index];
                    }
                    // technically, 49/50ths of a second
                    bytes_last_second += inner.tick_bytes[tick_index];
                }
            }
        }

        if bytes_this_tick as f64 + bytecount as f64 > self.bytes_per_tick * 1.1
            || bytes_last_window as f64 > self.bytes_per_tick * WINDOW_LENGTH as f64 * 1.05
            || bytes_last_second as f64 > self.bytes_per_tick * TIME_RESOLUTION as f64
        {
            return true;
        }

        let cur = current_tick as usize;
        if inner.tick_seconds[cur] != current_second {
            inner.tick_seconds[cur] = current_second;
            inner.tick_bytes[cur] = 0;
        }

        inner.tick_bytes[cur] += bytecount;
        false
    }

    /// Blocks (async) until the given byte count fits in the current quota.
    pub async fn wait_for_quota(&self, bytecount: i64) {
        loop {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);

            if !self.would_exceed(now, bytecount) {
                return;
            }

            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
}
