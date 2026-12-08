//! GalleryDownloader.java — the H@H Downloader mechanism (server-pushed
//! gallery downloads), including the 1.6.6 hardening: filelist tamper checks,
//! directory-traversal guards, and filename/filetype validation.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

const STATE_DOWNLOAD_FAILED: i32 = 0;
const STATE_DOWNLOAD_SUCCESSFUL: i32 = 1;
const STATE_ALREADY_DOWNLOADED: i32 = 2;

/// Shared context for the downloader task (the outer-class state of the Java
/// GalleryDownloader).
pub struct DLContext {
    pub gid: Mutex<i64>,
    /// (gid, minxres) of the last gallery to mark as downloaded on the next
    /// fetchqueue call, plus accumulated failure reports
    pub pending_mark: Mutex<Option<(i64, Option<String>)>>,
    pub failures: Mutex<Vec<String>>,
}

impl DLContext {
    fn new() -> DLContext {
        DLContext {
            gid: Mutex::new(0),
            pending_mark: Mutex::new(None),
            failures: Mutex::new(Vec::new()),
        }
    }

    fn log_failure(&self, fail: String) {
        let mut f = self.failures.lock().unwrap();
        if !f.contains(&fail) {
            f.push(fail);
        }
    }
}

pub struct GalleryDownloader;

impl GalleryDownloader {
    pub fn start(client: Arc<crate::client::ClientState>) {
        tokio::spawn(async move {
            let ctx = Arc::new(DLContext::new());

            let limiter = if crate::settings::with_read(|s| s.disable_download_bwm) {
                None
            } else {
                Some(Arc::new(crate::bandwidth::HTTPBandwidthMonitor::new()))
            };

            let downloads_available = true;
            let mut pending = false;
            let mut meta = GalleryMeta::empty();

            while !client.is_shutting_down() && downloads_available {
                if !pending {
                    pending = initialize_new_gallery_meta(&ctx, &mut meta, &client).await;
                }

                if !pending {
                    break;
                }

                let title = meta.title.clone().unwrap_or_default();
                crate::out::info(&format!("GalleryDownloader: Starting download of gallery: {}", title));

                *ctx.gid.lock().unwrap() = meta.gid;
                let filecount = meta.filecount;
                let mut galleryretry = 0;
                let mut total_failed_files = 0;
                let mut success = false;

                while !success && galleryretry < 10 && total_failed_files < filecount * 2 {
                    galleryretry += 1;
                    let mut successful_files = 0i64;

                    if let Some(files) = meta.gallery_files.as_mut() {
                        for g_file in files.iter_mut() {
                            if client.is_shutting_down() {
                                break;
                            }

                            let mut sleep_time_ms = 0u64;

                            if client.is_suspended() {
                                sleep_time_ms = 60000;
                            } else if download_directory_has_low_space() {
                                crate::out::warning("GalleryDownloader: Download suspended; there is less than the minimum allowed space left on the storage device.");
                                sleep_time_ms = 300000;
                            } else {
                                let download_state = g_file.download(&ctx, &client, limiter.as_ref()).await;

                                if download_state == STATE_DOWNLOAD_SUCCESSFUL {
                                    successful_files += 1;
                                    sleep_time_ms = 1000;
                                } else if download_state == STATE_ALREADY_DOWNLOADED {
                                    successful_files += 1;
                                } else if download_state == STATE_DOWNLOAD_FAILED {
                                    total_failed_files += 1;
                                    sleep_time_ms = 5000;
                                }
                            }

                            if sleep_time_ms > 0 {
                                tokio::time::sleep(std::time::Duration::from_millis(sleep_time_ms)).await;
                            }
                        }
                    }

                    if successful_files == filecount {
                        success = true;
                    }
                }

                finalize_gallery_download(&ctx, &mut meta, success).await;
            }

            // the GalleryDownloader thread is created on-demand. when it is done,
            // it goes away until needed again.
            crate::out::info("GalleryDownloader: Download thread finished.");
            client.gallery_downloader_running.store(false, Ordering::SeqCst);
        });
    }
}

pub struct GalleryMeta {
    gid: i64,
    filecount: i64,
    minxres: Option<String>,
    title: Option<String>,
    information: String,
    dlhash: Option<String>,
    todir: Option<PathBuf>,
    gallery_files: Option<Vec<GalleryFile>>,
}

#[derive(Debug)]
struct GalleryFile {
    tofile: PathBuf,
    filetype: String,
    filename: String,
    xres: String,
    expected_sha1_hash: Option<String>,
    page: i64,
    fileindex: i64,
    fileretry: i32,
    file_complete: bool,
}

impl GalleryMeta {
    fn empty() -> Self {
        GalleryMeta {
            gid: 0,
            filecount: 0,
            minxres: None,
            title: None,
            information: String::new(),
            dlhash: None,
            todir: None,
            gallery_files: None,
        }
    }

    fn is_valid(&self) -> bool {
        self.gid > 0
            && self.filecount > 0
            && self.minxres.is_some()
            && self.title.is_some()
            && self.todir.is_some()
            && self.gallery_files.is_some()
    }
}

fn download_directory_has_low_space() -> bool {
    if crate::settings::with_read(|s| s.skip_free_space_check) {
        return false;
    }
    let dir = crate::settings::with_read(|s| s.download_dir());
    let min_remaining = crate::settings::with_read(|s| s.disk_remaining_bytes);
    crate::tools::free_space(&dir).unwrap_or(0) < min_remaining + 1048576000
}

async fn finalize_gallery_download(ctx: &DLContext, meta: &mut GalleryMeta, success: bool) {
    if success {
        let title = meta.title.clone().unwrap_or_default();
        crate::out::info(&format!("GalleryDownloader: Finished download of gallery: {}", title));

        if let Some(todir) = &meta.todir {
            let info_path = todir.join("galleryinfo.txt");
            if let Err(e) = std::fs::write(&info_path, &meta.information) {
                crate::out::warning(&format!("GalleryDownloader: Could not write galleryinfo file: {}", e));
            }
        }
    } else {
        let title = meta.title.clone().unwrap_or_default();
        crate::out::warning(&format!("GalleryDownloader: Permanently failed downloading gallery: {}", title));
    }

    // markDownloaded = true; the next initialize_new_gallery_meta call both
    // marks this gallery as downloaded (removing it from the queue) and
    // fetches the metadata for the next one
    *ctx.pending_mark.lock().unwrap() = Some((meta.gid, meta.minxres.clone()));
}

async fn initialize_new_gallery_meta(
    ctx: &DLContext,
    meta: &mut GalleryMeta,
    _client: &Arc<crate::client::ClientState>,
) -> bool {
    let (mark_downloaded, failures) = {
        let mut guard = ctx.pending_mark.lock().unwrap();
        let taken = guard.take();
        match taken {
            Some((gid, minxres)) => {
                let failures = std::mem::take(&mut *ctx.failures.lock().unwrap());
                (Some((gid, minxres)), failures)
            }
            None => (None, Vec::new()),
        }
    };

    if let Some((prev_gid, prev_minxres)) = &mark_downloaded {
        if !failures.is_empty() {
            // tattletale
            crate::rpc::report_downloader_failures(&failures).await;
        }

        let _ = prev_minxres;
        let _ = prev_gid;
    }

    let add = match &mark_downloaded {
        Some((gid, minxres)) => format!("{};{}", gid, minxres.clone().unwrap_or_default()),
        None => String::new(),
    };

    let host = crate::settings::with(|s| s.get_rpc_server_host());
    let metaurl = format!(
        "{}{}/16/dl?{}",
        crate::settings::CLIENT_RPC_PROTOCOL,
        host,
        crate::rpc::get_url_query_string("fetchqueue", &add)
    );

    let gallery_meta = match crate::downloader::fetch_as_string(&metaurl, 30).await {
        Some(s) => s,
        None => return false,
    };

    if gallery_meta == "INVALID_REQUEST" {
        crate::out::warning("GalleryDownloader: Request was rejected by the server");
        return false;
    }

    if gallery_meta == "NO_PENDING_DOWNLOADS" {
        return false;
    }

    crate::out::debug("GalleryDownloader: Started gallery metadata parsing");

    // reset
    *meta = GalleryMeta::empty();
    let mut parse_state = 0usize;

    // to validate that the filelist is intact, the server returns a hash of the
    // client's secret key concatenated with the list of files to be downloaded
    let client_key = crate::settings::with_read(|s| s.client_key.clone());
    let mut checked_list = client_key;

    let mut todir: Option<PathBuf> = None;
    let mut gallery_files: Option<Vec<GalleryFile>> = None;
    let mut gid: i64 = 0;
    let mut filecount: i64 = 0;
    let mut minxres: Option<String> = None;
    let mut title: Option<String> = None;
    let mut dlhash: Option<String> = None;
    let mut information = String::new();
    let mut parse_failed = false;

    for s in gallery_meta.split('\n') {
        if s == "FILELIST" && parse_state == 0 {
            parse_state = 1;
            continue;
        }

        if s == "INFORMATION" && parse_state == 1 {
            parse_state = 2;
            continue;
        }

        if parse_state < 2 && s.is_empty() {
            continue;
        }

        if parse_state == 0 {
            let mut split = s.splitn(2, ' ');
            let key = split.next().unwrap_or("");
            let value = split.next().unwrap_or("");

            match key {
                "GID" => {
                    gid = value.parse().unwrap_or(0);
                    crate::out::debug(&format!("GalleryDownloader: Parsed gid={}", gid));
                }
                "FILECOUNT" => {
                    filecount = value.parse().unwrap_or(0);
                    gallery_files = Some((0..filecount.max(0)).map(|_| GalleryFile::placeholder()).collect());
                    crate::out::debug(&format!("GalleryDownloader: Parsed filecount={}", filecount));
                }
                "MINXRES" => {
                    if value == "org" || (!value.is_empty() && value.chars().all(|c| c.is_ascii_digit())) {
                        minxres = Some(value.to_string());
                        crate::out::debug(&format!("GalleryDownloader: Parsed minxres={}", value));
                    } else {
                        parse_failed = true;
                        break;
                    }
                }
                "DLHASH" => {
                    if value.len() == 40 && value.chars().all(|c| c.is_ascii_hexdigit()) {
                        dlhash = Some(value.to_lowercase());
                        crate::out::debug(&format!("GalleryDownloader: Parsed dlhash={}", value));
                    } else {
                        parse_failed = true;
                        break;
                    }
                }
                "TITLE" => {
                    let cleaned = clean_title(value);
                    title = Some(cleaned.clone());
                    crate::out::debug(&format!("GalleryDownloader: Parsed title={}", cleaned));

                    // MINXRES must be passed before TITLE for this to work. the
                    // only purpose is to make distinct titles
                    let mrx = minxres.clone().unwrap_or_default();
                    let xres_title = if mrx == "org" || mrx.is_empty() { String::new() } else { format!("-{}x", mrx) };
                    let postfix = format!(" [{}{}]", gid, xres_title);

                    let max_filename_length = crate::settings::with_read(|s| s.max_filename_length);
                    let title_length = cleaned.chars().count() as i64;
                    let postfix_length = postfix.chars().count() as i64;

                    let dir_name = if title_length + postfix_length > max_filename_length as i64 {
                        let keep = (max_filename_length as i64 - postfix_length - 3).max(0) as usize;
                        let truncated: String = cleaned.chars().take(keep).collect();
                        crate::out::debug(&format!("Truncated title with titleLength={} postfixLength={} truncatedTitle={}", title_length, postfix_length, truncated));
                        format!("{}...{}", truncated, postfix)
                    } else {
                        format!("{}{}", cleaned, postfix)
                    };

                    let downloaddir = crate::settings::with_read(|s| s.download_dir());
                    let mut candidate = downloaddir.join(&dir_name);

                    // just in case, check for directory traversal
                    if candidate.parent() != Some(downloaddir.as_path()) {
                        crate::out::warning("GalleryDownloader: Unexpected download location.");
                        parse_failed = true;
                        break;
                    }

                    if let Err(e) = crate::tools::check_and_create_dir(&candidate) {
                        crate::out::warning(&format!("GalleryDownloader: Could not create gallery download directory: {}", e));
                    }

                    if !candidate.exists() {
                        crate::out::warning(&format!("GalleryDownloader: Could not create gallery download directory \"{}\". Your filesystem may not support Unicode. Attempting fallback.", dir_name));
                        candidate = downloaddir.join(format!("{}{}", gid, xres_title));
                        let _ = crate::tools::check_and_create_dir(&candidate);
                    }

                    crate::out::debug(&format!("GalleryDownloader: Created directory {}", candidate.display()));
                    todir = Some(candidate);
                }
                _ => {}
            }
        } else if parse_state == 1 {
            // entries are on the form: page fileindex xres sha1hash filetype filename
            checked_list.push('\n');
            checked_list.push_str(s);

            let parts: Vec<&str> = s.splitn(6, ' ').collect();
            if parts.len() != 6 {
                parse_failed = true;
                break;
            }

            let page: i64 = parts[0].parse().unwrap_or(0);
            let fileindex: i64 = parts[1].parse().unwrap_or(0);
            let xres = parts[2].to_string();

            // sha1hash can be "unknown" if the file has not been generated yet
            let sha1hash = if parts[3] == "unknown" { None } else { Some(parts[3].to_string()) };

            let filetype = parts[4].to_string();
            let filename = parts[5].to_string();

            let filename_ok = !filename.is_empty()
                && filename.len() <= 250
                && filename
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
                && !filename.contains("..");

            if !filename_ok {
                crate::out::warning(&format!("GalleryDownloader: Invalid filename for page={}", page));
                parse_failed = true;
                break;
            }

            if !matches!(filetype.as_str(), "jpg" | "gif" | "png" | "webp") {
                crate::out::warning(&format!("GalleryDownloader: Invalid filetype for page={}", page));
                parse_failed = true;
                break;
            }

            let todir_ref = match &todir {
                Some(t) => t.clone(),
                None => {
                    parse_failed = true;
                    break;
                }
            };

            match GalleryFile::new(page, fileindex, xres, sha1hash, filetype, filename, &todir_ref) {
                Ok(gf) => {
                    crate::out::debug(&format!("GalleryDownloader: Parsed file {:?}", gf));
                    if let Some(files) = gallery_files.as_mut() {
                        if page >= 1 && (page as usize) <= files.len() {
                            files[(page - 1) as usize] = gf;
                        } else {
                            crate::out::warning(&format!("GalleryDownloader: Invalid page number {}", page));
                            parse_failed = true;
                            break;
                        }
                    }
                }
                Err(e) => {
                    crate::out::warning(&e);
                    parse_failed = true;
                    break;
                }
            }
        } else {
            information.push_str(s);
            information.push('\n');
        }
    }

    if parse_failed {
        crate::out::warning("GalleryDownloader: Failed to parse metadata for new gallery");
        return false;
    }

    // ensure that the provided file list has not been tampered with before we
    // actually download anything
    let checked_hash = crate::tools::sha1_string(&checked_list);

    let dlhash_ok = dlhash.as_deref().map(|h| h == checked_hash).unwrap_or(false);
    if dlhash.is_none() || !dlhash_ok {
        crate::out::warning(&format!(
            "GalleryDownloader: Aborted download; checkedHash={} does not match expected dlhash={}",
            checked_hash,
            dlhash.unwrap_or_default()
        ));
        return false;
    }

    meta.gid = gid;
    meta.filecount = filecount;
    meta.minxres = minxres;
    meta.title = title;
    meta.information = information;
    meta.dlhash = dlhash;
    meta.todir = todir;
    meta.gallery_files = gallery_files;

    meta.is_valid()
}

/// Java: title.replaceAll("(\\*|\\\"|\\\\|<|>|:\\|\\?)", "").replaceAll("\\s+", " ").replaceAll("(^\\s+|\\s+$)", "")
fn clean_title(t: &str) -> String {
    let mut out = String::with_capacity(t.len());
    let mut last_ws = false;
    for c in t.chars() {
        if matches!(c, '*' | '"' | '\\' | '<' | '>' | ':' | '|' | '?') {
            continue;
        }
        if c.is_whitespace() {
            if !last_ws {
                out.push(' ');
            }
            last_ws = true;
        } else {
            out.push(c);
            last_ws = false;
        }
    }
    out.trim().to_string()
}

impl GalleryFile {
    fn placeholder() -> GalleryFile {
        GalleryFile {
            tofile: PathBuf::new(),
            filetype: String::new(),
            filename: String::new(),
            xres: String::new(),
            expected_sha1_hash: None,
            page: 0,
            fileindex: 0,
            fileretry: 0,
            file_complete: false,
        }
    }

    fn new(
        page: i64,
        fileindex: i64,
        xres: String,
        expected_sha1_hash: Option<String>,
        filetype: String,
        filename: String,
        todir: &PathBuf,
    ) -> Result<GalleryFile, String> {
        let tofile = todir.join(format!("{}.{}", filename, filetype));

        // check for directory traversal
        if tofile.parent() != Some(todir) {
            return Err(format!(
                "GalleryDownloader: Attempted creating file {} outside of its parent directory",
                tofile.display()
            ));
        }

        Ok(GalleryFile {
            tofile,
            filetype,
            filename,
            xres,
            expected_sha1_hash,
            page,
            fileindex,
            fileretry: 0,
            file_complete: false,
        })
    }

    fn display_str(&self, gid: i64) -> String {
        format!(
            "gid={} page={} fileindex={} xres={} filetype={} filename={}",
            gid, self.page, self.fileindex, self.xres, self.filetype, self.filename
        )
    }

    async fn download(
        &mut self,
        ctx: &DLContext,
        _client: &Arc<crate::client::ClientState>,
        limiter: Option<&Arc<crate::bandwidth::HTTPBandwidthMonitor>>,
    ) -> i32 {
        if self.file_complete {
            return STATE_ALREADY_DOWNLOADED;
        }

        if self.tofile.is_file() {
            let mut verified = false;

            let len = std::fs::metadata(&self.tofile).map(|m| m.len()).unwrap_or(0);
            if len > 0 {
                match &self.expected_sha1_hash {
                    None => {
                        // if the file was generated on-demand for this download, we cannot verify the hash
                        verified = true;
                    }
                    Some(expected) => {
                        if crate::cache::validate_file_hash(&self.tofile, expected) {
                            verified = true;
                            crate::out::debug(&format!("GalleryDownloader: Verified SHA-1 hash for {}: {}", self.display_str(*ctx.gid.lock().unwrap()), expected));
                        }
                    }
                }
            }

            if verified {
                self.file_complete = true;
                return STATE_ALREADY_DOWNLOADED;
            } else {
                let _ = std::fs::remove_file(&self.tofile);
            }
        }

        // if this turns out to be a file that can be handled by this client, the
        // returned link will be to localhost, which will trigger a static range
        // fetch using the standard mechanism
        self.fileretry += 1;
        let gid = *ctx.gid.lock().unwrap();
        let source = crate::rpc::get_downloader_fetch_url(gid, self.page, &self.fileindex.to_string(), &self.xres, self.fileretry).await;

        let mut file_complete = false;

        match source {
            None => {
                crate::out::warning(&format!("Failed to fetch source URL for page={}", self.page));
            }
            Some(url) => {
                if !url.starts_with("http://") && !url.starts_with("https://") {
                    crate::out::warning(&format!("Invalid protocol for source URL for page={}", self.page));
                } else {
                    let tofile = self.tofile.clone();
                    let fileretry = self.fileretry;
                    let limiter_cloned = limiter.cloned();
                    let url2 = url.clone();
                    let result = tokio::task::spawn_blocking(move || {
                        let mut dler = crate::downloader::FileDownloader::new_to_file(&url2, 10, 300, tofile, fileretry > 1);
                        if let Some(l) = limiter_cloned {
                            dler.set_download_limiter(l);
                        }
                        dler.download_file()
                    })
                    .await
                    .unwrap_or(false);

                    file_complete = result;

                    if file_complete {
                        if let Some(expected) = &self.expected_sha1_hash {
                            if !crate::cache::validate_file_hash(&self.tofile, expected) {
                                file_complete = false;
                                crate::out::debug(&format!("GalleryDownloader: Corrupted download for {}, forcing retry", self.display_str(gid)));
                            } else {
                                crate::out::debug(&format!("GalleryDownloader: Verified SHA-1 hash for {}: {}", self.display_str(gid), expected));
                            }
                        }
                    }

                    crate::out::debug(&format!(
                        "GalleryDownloader: Download of {} {} (attempt={})",
                        self.display_str(gid),
                        if file_complete { "successful" } else { "FAILED" },
                        self.fileretry
                    ));

                    if file_complete {
                        crate::stats::file_rcvd();
                        crate::out::info(&format!(
                            "GalleryDownloader: Finished downloading gid={} page={}: {}.{}",
                            gid, self.page, self.filename, self.filetype
                        ));
                    } else {
                        ctx.log_failure(format!("{}-{}-{}", host_of_url(&url), self.fileindex, self.xres));
                    }
                }
            }
        }

        if !file_complete && self.tofile.is_file() {
            let _ = std::fs::remove_file(&self.tofile);
        }

        self.file_complete = file_complete;
        if file_complete {
            STATE_DOWNLOAD_SUCCESSFUL
        } else {
            STATE_DOWNLOAD_FAILED
        }
    }
}

fn host_of_url(url: &str) -> String {
    let rest = url.split("://").nth(1).unwrap_or(url);
    let end = rest.find('/').unwrap_or(rest.len());
    let hostport = &rest[..end];
    match hostport.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => hostport.to_string(),
    }
}
