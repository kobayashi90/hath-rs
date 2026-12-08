//! FileDownloader.java — HTTP(S) fetch with strict Content-Length handling,
//! retries, optional proxy and optional bandwidth limiting.
//!
//! The Java version uses URLConnection; here we use ureq (sync, run inside
//! tokio blocking tasks) with rustls. Protocol behavior is preserved:
//!   - Connect timeout 5s, read timeout as given, Connection: Close
//!   - User-Agent: "Hentai@Home <version>"
//!   - A missing Content-Length aborts the transfer
//!   - Memory-buffer downloads are capped at 10 MiB, file downloads at the
//!     server-configured max allowed filesize
//!   - 3 retries; a 404 is fatal (no retry), everything else retries

use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

pub enum Destination {
    Memory,
    Discard,
    File(PathBuf),
}

#[derive(Default)]
pub struct DownloadStats {
    pub content_length: i64,
    pub time_download_start: i64,
    pub time_first_byte: i64,
    pub time_download_finish: i64,
    pub writeoff: i64,
}

pub struct FileDownloader {
    url: String,
    timeout: u64,
    max_dl_time: u64,
    retries: u32,
    allow_proxy: bool,
    discard_data: bool,
    output_path: Option<PathBuf>,
    pub result: Arc<std::sync::Mutex<DownloadStats>>,
    successful: bool,
    data: Option<Vec<u8>>,
    limiter: Option<Arc<crate::bandwidth::HTTPBandwidthMonitor>>,
}

fn agent(allow_proxy: bool, timeout: u64) -> ureq::Agent {    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(timeout))
        .timeout_write(Duration::from_secs(timeout))
        .redirects(10);

    if allow_proxy {
        let proxy = crate::settings::with_read(|s| s.image_proxy_url());
        if let Some(p) = proxy {
            if let Ok(pr) = ureq::Proxy::new(&p) {
                builder = builder.proxy(pr);
            }
        }
    }

    builder.build()
}

/// Public agent factory for the proxy pass-through (uploads honor the
/// image proxy setting like Settings.getImageProxy()).
pub fn proxy_agent() -> ureq::Agent {
    agent(true, 300)
}

impl FileDownloader {
    pub fn new(url: &str, timeout: u64, max_dl_time: u64) -> Self {
        FileDownloader {
            url: url.to_string(),
            timeout,
            max_dl_time,
            retries: 3,
            allow_proxy: false,
            discard_data: false,
            output_path: None,
            result: Arc::new(std::sync::Mutex::new(DownloadStats::default())),
            successful: false,
            data: None,
            limiter: None,
        }
    }

    pub fn new_discard(url: &str, timeout: u64, max_dl_time: u64) -> Self {
        let mut d = FileDownloader::new(url, timeout, max_dl_time);
        d.discard_data = true;
        d
    }

    pub fn new_to_file(url: &str, timeout: u64, max_dl_time: u64, output_path: PathBuf, allow_proxy: bool) -> Self {
        let mut d = FileDownloader::new(url, timeout, max_dl_time);
        d.output_path = Some(output_path);
        d.allow_proxy = allow_proxy;
        d
    }

    pub fn set_download_limiter(&mut self, limiter: Arc<crate::bandwidth::HTTPBandwidthMonitor>) {
        self.limiter = Some(limiter);
    }

    pub fn is_successful(&self) -> bool {
        self.successful
    }

    pub fn get_content_length(&self) -> i64 {
        self.result.lock().unwrap().content_length
    }

    pub fn get_download_time_millis(&self) -> i64 {
        let r = self.result.lock().unwrap();
        r.time_download_finish - r.time_download_start
    }

    /// Runs the download synchronously (call from a blocking context).
    pub fn download_file(&mut self) -> bool {
        self.run();
        self.successful
    }

    pub fn get_data(&self) -> Option<&Vec<u8>> {
        self.data.as_ref()
    }

    pub fn run(&mut self) {
        self.successful = false;
        let mut retries_left = self.retries as i32;

        while retries_left > 0 {
            retries_left -= 1;

            match self.attempt() {
                AttemptResult::Ok => {
                    self.successful = true;
                    break;
                }
                AttemptResult::NotFound => {
                    crate::out::warning("Server returned: 404 Not Found");
                    break;
                }
                AttemptResult::Retry(e) => {
                    crate::out::warning(&e);
                    if retries_left > 0 {
                        crate::out::warning(&format!("Retrying.. ({} tries left)", retries_left));
                    }
                }
            }
        }

        if !self.successful {
            crate::out::warning(&format!("Exhausted retries or aborted getting {}", self.url));
        }
    }

    fn attempt(&mut self) -> AttemptResult {
        crate::out::debug(&format!("Connecting to {}...", self.url));

        let a = agent(self.allow_proxy, self.timeout);
        let call = a.get(&self.url)
            .set("Connection", "Close")
            .set("User-Agent", &format!("Hentai@Home {}", crate::settings::CLIENT_VERSION));

        let resp = match call.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) if code == 404 => {
                return AttemptResult::NotFound;
            }
            Err(e) => return AttemptResult::Retry(e.to_string()),
        };

        let content_length: i64 = match resp.header("Content-Length").and_then(|v| v.parse().ok()) {
            Some(n) => n,
            None => {
                // since we control all systems in this case, we'll demand that
                // clients and servers always send the Content-Length
                return AttemptResult::Retry(
                    "Request host did not send Content-Length, aborting transfer. Note: A common reason for this is running firewalls with outgoing restrictions or programs like PeerGuardian/PeerBlock. Verify that the remote host is not blocked.".into(),
                );
            }
        };

        if content_length < 0 {
            return AttemptResult::Retry("Invalid Content-Length".into());
        }

        if content_length > 10485760 && !self.discard_data && self.output_path.is_none() {
            // if we're writing to a buffer, hard limit responses to 10MB
            return AttemptResult::Retry(format!(
                "Reported contentLength {} exceeds max allowed size for memory buffer download",
                content_length
            ));
        }

        let max_allowed = crate::settings::with_read(|s| s.max_allowed_file_size as i64);
        if content_length > max_allowed {
            return AttemptResult::Retry(format!(
                "Reported contentLength {} exceeds currently max allowed filesize {}",
                content_length, max_allowed
            ));
        }

        let mut reader = resp.into_reader();

        let start = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        self.result.lock().unwrap().time_download_start = start;

        let mut writeoff: i64 = 0;
        let mut buffer = vec![0u8; 16384];

        let mut out_file = match &self.output_path {
            Some(p) => match std::fs::File::create(p) {
                Ok(f) => Some(f),
                Err(e) => return AttemptResult::Retry(format!("Could not open output file: {}", e)),
            },
            None => None,
        };

        self.data = if self.discard_data || out_file.is_some() {
            None
        } else {
            Some(Vec::with_capacity(content_length.max(0) as usize))
        };

        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    let mut r = self.result.lock().unwrap();
                    if r.time_first_byte == 0 {
                        r.time_first_byte = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as i64)
                            .unwrap_or(0);
                    }
                    drop(r);

                    if let Some(f) = out_file.as_mut() {
                        use std::io::Write;
                        if let Err(e) = f.write_all(&buffer[..n]) {
                            return AttemptResult::Retry(format!("Write error: {}", e));
                        }
                    } else if let Some(data) = self.data.as_mut() {
                        data.extend_from_slice(&buffer[..n]);
                    }

                    writeoff += n as i64;

                    if let Some(lim) = &self.limiter {
                        // sync throttle: the limiter's tick math is sync-friendly
                        lim.wait_for_quota_sync(n as i64);
                    }
                }
                Err(e) => {
                    return AttemptResult::Retry(format!("Read error: {}", e));
                }
            }
        }

        let finish = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        {
            let mut r = self.result.lock().unwrap();
            r.time_download_finish = finish;
            r.content_length = content_length;
            r.writeoff = writeoff;
        }

        let successful = writeoff == content_length;
        let dltime = finish - start;
        crate::out::debug(&format!(
            "Finished download for {} in {} ms, writeoff={}, successful={}",
            self.url, dltime, writeoff, successful
        ));
        crate::stats::bytes_rcvd(writeoff as u64);

        if successful {
            AttemptResult::Ok
        } else {
            AttemptResult::Retry("Truncated transfer".into())
        }
    }
}

enum AttemptResult {
    Ok,
    NotFound,
    Retry(String),
}

/// Convenience used by the RPC layer (ServerResponse.getResponseAsString):
/// downloads into a memory buffer and returns the ASCII body.
pub async fn fetch_as_string(url: &str, timeout_secs: u64) -> Option<String> {
    let url = url.to_string();
    tokio::task::spawn_blocking(move || {
        let mut dl = FileDownloader::new(&url, timeout_secs, timeout_secs);
        if dl.download_file() {
            dl.get_data().map(|d| String::from_utf8_lossy(d).into_owned())
        } else {
            None
        }
    })
    .await
    .ok()
    .flatten()
}

/// FileDownloader with an output path, used for cert/cert-file downloads.
pub async fn download_to_file(
    url: &str,
    timeout_secs: u64,
    max_dl_secs: u64,
    path: PathBuf,
    allow_proxy: bool,
) -> Option<bool> {
    let url = url.to_string();
    tokio::task::spawn_blocking(move || {
        let mut dl = FileDownloader::new_to_file(&url, timeout_secs, max_dl_secs, path, allow_proxy);
        Some(dl.download_file())
    })
    .await
    .ok()
    .flatten()
}

/// The Java version suspends a thread in waitForQuota; for synchronous
/// downloaders we spin the same tick math with std sleeps.
impl crate::bandwidth::HTTPBandwidthMonitor {
    pub fn wait_for_quota_sync(&self, bytecount: i64) {
        loop {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            if !self.would_exceed(now, bytecount) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
