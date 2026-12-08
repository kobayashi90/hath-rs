//! ProxyFileDownloader.java — pass-through of on-demand static range fetches.
//!
//! The original runs an upstream reader thread that pushes bytes into a temp
//! file while the HTTPSession serves them to the requesting client from the
//! same file. Here the upstream reader is a blocking task writing to the temp
//! file and updating a watch channel with the written offset; the serving side
//! awaits that offset before reading ahead.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::watch;

pub struct ProxyState {
    fileid: String,
    sources: Vec<String>,
    temp_file: Option<PathBuf>,
    writeoff: watch::Sender<u64>,
    writeoff_rx: watch::Receiver<u64>,
    readoff_rx: watch::Receiver<u64>,
    readoff_tx: watch::Sender<u64>,
    content_length: u64,
    upstream_done: watch::Receiver<bool>,
    upstream_done_tx: watch::Sender<bool>,
    proxy_done: watch::Receiver<bool>,
    proxy_done_tx: watch::Sender<bool>,
    sha1_digest: Arc<std::sync::Mutex<Option<String>>>, // set by the upstream task at the end
    initialized: bool,
    /// used by the Processor for header purposes
    pub content_length_override: i64,
}

impl ProxyState {
    pub fn new(fileid: String, sources: Vec<String>) -> ProxyState {
        let (wt, wr) = watch::channel(0u64);
        let (rt, rr) = watch::channel(0u64);
        let (dt, dr) = watch::channel(false);
        let (pt, pr) = watch::channel(false);
        ProxyState {
            fileid,
            sources,
            temp_file: None,
            writeoff: wt,
            writeoff_rx: wr,
            readoff_rx: rr,
            readoff_tx: rt,
            content_length: 0,
            upstream_done: dr,
            upstream_done_tx: dt,
            proxy_done: pr,
            proxy_done_tx: pt,
            sha1_digest: Arc::new(std::sync::Mutex::new(None)),
            initialized: false,
            content_length_override: 0,
        }
    }

    pub fn content_length(&self) -> i64 {
        if self.content_length_override > 0 {
            self.content_length_override
        } else {
            self.content_length as i64
        }
    }

    /// ProxyFileDownloader.initialize — tries each source until one connects
    /// properly, then spawns the upstream reader. Returns (contentLength,
    /// contentType) or an HTTP status code.
    pub async fn initialize(&mut self) -> Result<(u64, String), u16> {
        if self.initialized {
            return Ok((self.content_length, self.mime_type()));
        }

        crate::out::debug(&format!("ProxyFileDownloader::initialize with fileid={}", self.fileid));

        let hv = crate::hvfile::HVFile::from_fileid(&self.fileid);
        let hv = match hv {
            Some(h) => h,
            None => return Err(500),
        };

        let mut retval: u16 = 500;

        for source in &self.sources {
            crate::out::debug(&format!("ProxyFileDownloader: Requesting file download from {}", source));

            // we'll need to run this in a blocking thread so we can push data to
            // the originating client at the same time we download it
            let source = source.clone();
            let fileid = self.fileid.clone();
            let max_allowed = crate::settings::with_read(|s| s.max_allowed_file_size);
            let expected_size = hv.get_size();

            let connect = tokio::task::spawn_blocking(move || -> Result<ureq::Response, u16> {
                let a = crate::downloader::proxy_agent();
                let (cid, ckey) = crate::settings::with_read(|s| (s.client_id, s.client_key.clone()));
                let auth = format!("{}-{}", cid, crate::tools::sha1_string(&format!("{}{}", ckey, fileid)));
                let call = a.get(&source)
                    .set("Hath-Request", &auth)
                    .set("User-Agent", &format!("Hentai@Home {}", crate::settings::CLIENT_VERSION))
                    .timeout(std::time::Duration::from_secs(300));
                match call.call() {
                    Ok(resp) => {
                        let cl: Option<i64> = resp.header("Content-Length").and_then(|v| v.parse().ok());
                        match cl {
                            None => Err(502),
                            Some(cl) if cl < 0 => Err(502),
                            Some(cl) if cl as u64 > max_allowed => {
                                crate::out::warning(&format!("Reported contentLength {} exceeds currently max allowed filesize {}", cl, max_allowed));
                                Err(502)
                            }
                            Some(cl) if cl as u64 != expected_size => {
                                crate::out::warning(&format!("Reported contentLength {} does not match expected length of file {}", cl, fileid));
                                Err(502)
                            }
                            Some(cl) => {
                                let _ = cl;
                                Ok(resp)
                            }
                        }
                    }
                    Err(ureq::Error::Status(code, _)) => Err(if code == 404 { 502 } else { 502 }),
                    Err(_) => Err(502),
                }
            })
            .await;

            let resp = match connect {
                Ok(Ok(resp)) => resp,
                Ok(Err(code)) => {
                    retval = code;
                    continue;
                }
                Err(_) => {
                    retval = 500;
                    continue;
                }
            };

            let content_length = resp
                .header("Content-Length")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);

            // create the temporary file used to hold the proxied data
            let tempdir = crate::settings::with_read(|s| s.temp_dir());
            let temp_file = tempdir.join(format!(
                "proxyfile_{}_{}",
                std::process::id(),
                crate::settings::rand_u32()
            ));
            self.temp_file = Some(temp_file.clone());
            self.content_length = content_length;

            // fork off the upstream reader while we return to the HTTP session
            let (fileid, expected_hash, writeoff_tx, done_tx, digest_slot) = (
                self.fileid.clone(),
                hv.get_hash().to_string(),
                self.writeoff.clone(),
                self.upstream_done_tx.clone(),
                self.sha1_digest.clone(),
            );

            tokio::task::spawn_blocking(move || {
                upstream_reader(Some(resp), temp_file, content_length, expected_hash, fileid, writeoff_tx, done_tx, digest_slot);
            });

            self.initialized = true;
            retval = 200;
            break;
        }

        if retval == 200 {
            Ok((self.content_length, self.mime_type()))
        } else {
            Err(retval)
        }
    }

    fn mime_type(&self) -> String {
        crate::hvfile::HVFile::from_fileid(&self.fileid)
            .map(|h| h.get_mime_type().to_string())
            .unwrap_or_else(|| "application/octet-stream".into())
    }

    /// HTTPResponseProcessorProxy.fillBuffer, expressed as chunked reads.
    pub async fn next_chunk(&mut self) -> Option<Vec<u8>> {
        let temp = self.temp_file.clone()?;
        let content_length = self.content_length;
        let mut readoff = *self.readoff_rx.borrow();

        if readoff >= content_length {
            return None;
        }

        loop {
            let writeoff = *self.writeoff_rx.borrow();

            // serve whatever has been written so far; the original only reads
            // ahead of the upstream thread, never past it
            if writeoff > readoff {
                break;
            }

            if *self.upstream_done.borrow() && writeoff <= readoff {
                // upstream finished (or failed) without delivering more data
                return None;
            }

            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let len = 16384usize.min((content_length - readoff) as usize);
        let readoff_clone = readoff;
        let buf = match tokio::task::spawn_blocking(move || -> Option<Vec<u8>> {
            let mut f = std::fs::File::open(&temp).ok()?;
            f.seek(SeekFrom::Start(readoff_clone)).ok()?;
            let mut chunk = vec![0u8; len];
            let n = f.read(&mut chunk).ok()?;
            chunk.truncate(n);
            Some(chunk)
        })
        .await
        {
            Ok(Some(chunk)) if !chunk.is_empty() => chunk,
            _ => return None,
        };

        readoff += buf.len() as u64;
        let _ = self.readoff_tx.send(readoff);
        Some(buf)
    }

    /// ProxyFileDownloader.proxyThreadCompleted
    pub async fn proxy_thread_completed(self) {
        crate::stats::file_sent();
        let _ = self.proxy_done_tx.send(true);
        self.check_finalize().await;
    }

    async fn check_finalize(self) {
        // we have to wait for both the upstream and downstream transfers to
        // complete before we can close this file
        if !*self.upstream_done.borrow() || !*self.proxy_done.borrow() {
            return;
        }

        let temp = match &self.temp_file {
            Some(t) => t.clone(),
            None => return,
        };

        let actual_len = std::fs::metadata(&temp).map(|m| m.len()).unwrap_or(0);

        if actual_len != self.content_length {
            crate::out::debug(&format!(
                "Proxy-downloaded file {} is incomplete, and will not be stored. (bytes={})",
                self.fileid, actual_len
            ));
        } else {
            let digest = self.sha1_digest.lock().unwrap().clone();

            match digest {
                Some(d) if d != self.expected_hash() => {
                    crate::out::debug(&format!("Proxy-downloaded file {} is corrupt, and will not be stored. (digest={})", self.fileid, d));
                }
                Some(_) => {
                    let hv = crate::hvfile::HVFile::from_fileid(&self.fileid);
                    if let Some(hv) = hv {
                        let mut cache = crate::client::global_cache();
                        if cache.import_file_to_cache(&temp, &hv) {
                            crate::out::debug(&format!("Proxy-downloaded file {} was successfully stored in cache.", self.fileid));
                        } else {
                            crate::out::debug(&format!("Proxy-downloaded file {} exists or could not be imported to the cache.", self.fileid));
                        }
                    }
                }
                None => {
                    crate::out::debug(&format!("Proxy-downloaded file {} could not be verified, and will not be stored.", self.fileid));
                }
            }
        }

        let _ = std::fs::remove_file(&temp);
    }

    fn expected_hash(&self) -> String {
        crate::hvfile::HVFile::from_fileid(&self.fileid)
            .map(|h| h.get_hash().to_string())
            .unwrap_or_default()
    }
}

/// The upstream reader: reads from the connection into the temp file, hashing
/// on the fly and publishing the write offset. Mirrors ProxyFileDownloader.run.
fn upstream_reader(
    mut resp: Option<ureq::Response>,
    temp_file: PathBuf,
    content_length: u64,
    expected_hash: String,
    fileid: String,
    writeoff_tx: watch::Sender<u64>,
    done_tx: watch::Sender<bool>,
    digest_slot: Arc<std::sync::Mutex<Option<String>>>,
) {
    use sha1::Digest;

    let mut trycounter = 3;
    let mut stream_success = false;

    // NOTE: ureq responses are consumed once, so a failed pass-through cannot
    // be retried with the same connection (the Java code reuses it). We keep
    // the single-attempt behavior and report failure upstream.
    while !stream_success && trycounter > 0 {
        trycounter -= 1;

        let resp = match resp.take() {
            Some(r) => r,
            None => break,
        };
        let mut reader = resp.into_reader();

        let mut file = match std::fs::OpenOptions::new().create(true).write(true).open(&temp_file) {
            Ok(f) => f,
            Err(e) => {
                crate::out::warning(&format!("ProxyFileDownloader: Could not create temp file: {}", e));
                break;
            }
        };

        let mut hasher = sha1::Sha1::new();
        let mut writeoff: u64 = 0;
        let mut buf = vec![0u8; 65536];
        let mut success = true;
        let start = std::time::Instant::now();

        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    if writeoff < content_length {
                        crate::out::warning(&format!("\nServer sent premature EOF, aborting.. ({} of {} bytes received)", writeoff, content_length));
                        success = false;
                    }
                    break;
                }
                Ok(n) => {
                    if let Err(e) = file.write_all(&buf[..n]) {
                        crate::out::warning(&format!("ProxyFileDownloader: Write error: {}", e));
                        success = false;
                        break;
                    }
                    hasher.update(&buf[..n]);
                    writeoff += n as u64;
                    crate::stats::bytes_rcvd(n as u64);
                    let _ = writeoff_tx.send(writeoff);

                    if start.elapsed() > std::time::Duration::from_secs(300) {
                        crate::out::warning("\nDownload time limit has expired, aborting...");
                        success = false;
                        break;
                    }
                }
                Err(e) => {
                    crate::out::warning(&format!("ProxyFileDownloader: Read error: {}", e));
                    success = false;
                    break;
                }
            }
        }

        if success && writeoff == content_length {
            stream_success = true;
            crate::stats::file_rcvd();
            *digest_slot.lock().unwrap() = Some(crate::tools::hex_encode(&hasher.finalize()));
        } else {
            // reset state for the next attempt
            let _ = file.set_len(0);
            let _ = writeoff_tx.send(0);
            crate::out::debug(&format!("Retrying.. ({} tries left)", trycounter));
            break; // the consumed response cannot be reused; see note above
        }
    }

    let _ = fileid;
    let _ = expected_hash;
    let _ = done_tx.send(true);
}
