//! CacheHandler.java + CachePruner.java + FileValidator.java — cache
//! management, LRU tracking, pruning and persistence.
//!
//! Persistence note: the original persists `pcache_*` as Java-serialized
//! objects. Those blobs cannot be parsed without a JVM, so this port stores
//! its own format (raw LRU array + JSON ages) under the same filenames with
//! the same info-file scheme and SHA-1 cross-checks. A pre-existing Java
//! client's pcache files will fail the hash/format check and trigger a
//! rescan — safe in both directions.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

pub const LRU_CACHE_SIZE: usize = 1048576;
const WANT_FREE: u64 = 104857600;

pub struct CacheHandler {
    static_range_oldest: HashMap<String, i64>,
    lru_cache_table: Vec<u16>,
    lru_clear_pointer: usize,
    cache_count: i64,
    cache_size: u64,
    last_file_verification: i64,
    cache_loaded: bool,
    /// pruner tick frequency, managed from the client loop (CachePruner)
    pub check_frequency: std::sync::atomic::AtomicI64,
    cache_check_ticks: std::sync::atomic::AtomicI64,
    disk_check_ticks: std::sync::atomic::AtomicI64,
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl CacheHandler {
    /// Placeholder instance used before the real CacheHandler::new scan runs.
    pub fn empty() -> CacheHandler {
        CacheHandler {
            static_range_oldest: HashMap::new(),
            lru_cache_table: vec![0; LRU_CACHE_SIZE],
            lru_clear_pointer: 0,
            cache_count: 0,
            cache_size: 0,
            last_file_verification: 0,
            cache_loaded: false,
            check_frequency: std::sync::atomic::AtomicI64::new(60),
            cache_check_ticks: std::sync::atomic::AtomicI64::new(0),
            disk_check_ticks: std::sync::atomic::AtomicI64::new(0),
        }
    }
    /// CacheHandler constructor — initializes the cache system. Blocking;
    /// call from a blocking context before the HTTP server starts.
    pub fn new(client_running: Arc<crate::client::ClientState>) -> std::io::Result<CacheHandler> {
        let mut ch = CacheHandler {
            static_range_oldest: HashMap::new(),
            lru_cache_table: vec![0; LRU_CACHE_SIZE],
            lru_clear_pointer: 0,
            cache_count: 0,
            cache_size: 0,
            last_file_verification: 0,
            cache_loaded: false,
            check_frequency: std::sync::atomic::AtomicI64::new(60),
            cache_check_ticks: std::sync::atomic::AtomicI64::new(0),
            disk_check_ticks: std::sync::atomic::AtomicI64::new(0),
        };

        // delete orphans from the temp dir
        let tempdir = crate::settings::with_read(|s| s.temp_dir());
        if let Ok(entries) = std::fs::read_dir(&tempdir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() {
                    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    if !name.starts_with("log_") && !name.starts_with("pcache_") && name != "client_login" {
                        crate::out::debug(&format!("CacheHandler: Deleted orphaned temporary file {}", p.display()));
                        let _ = std::fs::remove_file(&p);
                    }
                } else {
                    crate::out::warning(&format!("CacheHandler: Found a non-file {} in the temp directory, won't delete.", p.display()));
                }
            }
        }

        let mut fast_startup = false;
        let rescan = crate::settings::with_read(|s| s.rescan_cache);

        if !rescan {
            crate::out::info("CacheHandler: Attempting to load persistent cache data...");
            if ch.load_persistent_data() {
                crate::out::info("CacheHandler: Successfully loaded persistent cache data");
                fast_startup = true;
            } else {
                crate::out::info("CacheHandler: Persistent cache data is not available");
            }
        }

        ch.delete_persistent_data();

        if !fast_startup {
            crate::out::info("CacheHandler: Initializing the cache system...");

            // do the initial cache cleanup/reorg. this will move any qualifying
            // files left in the first-level cache directory to the second level.
            ch.startup_cache_cleanup();

            if client_running.is_shutting_down() {
                return Ok(ch);
            }

            // we need to zero out everything in case of a partially failed persistent load
            ch.lru_clear_pointer = 0;
            ch.cache_count = 0;
            ch.cache_size = 0;
            ch.lru_cache_table = vec![0; LRU_CACHE_SIZE];
            ch.static_range_oldest = HashMap::new();

            ch.startup_init_cache();
        }

        // free space checks
        if !crate::settings::with_read(|s| s.skip_free_space_check) {
            let cachedir = crate::settings::with_read(|s| s.cache_dir());
            let free = crate::tools::free_space(&cachedir).unwrap_or(0);
            let total = crate::tools::total_space(&cachedir).unwrap_or(0);
            let needed = crate::settings::with_read(|s| s.disk_limit_bytes as i64) - ch.get_cache_size_with_overhead() as i64;

            if (free as i64) < needed {
                client_running.set_fast_shutdown();
                crate::client::die_with_error(&format!(
                    "The storage device does not have enough space available for the set maximum cache size.\nThe maximum cache size is set to {} GiB, and the total disk space currently available for the cache is {} GiB.\nFree up space for H@H, or reduce the cache size from the H@H settings page:\nhttps://e-hentai.org/hentaiathome.php?cid={}",
                    (crate::settings::with_read(|s| s.disk_limit_bytes) as f64 / 1073741824.0).ceil(),
                    ((free + ch.get_cache_size_with_overhead()) as f64 / 1073741824.0).floor(),
                    crate::settings::with_read(|s| s.client_id)
                ));
            }

            if total > 0 && free < total / 10 {
                crate::out::info("WARNING: The storage device used for the cache has less than 10% free space. This is fine for SSDs, but if this is a HDD, 10-15% free space is necessary to avoid file fragmentation issues.");
            }
        }

        if ch.cache_count < 1 && crate::settings::with_read(|s| s.static_range_count) > 20 {
            // note: if the client is started with an empty cache and many static ranges assigned, it will cause a major loss of trust.
            client_running.set_fast_shutdown();
            let cid = crate::settings::with_read(|s| s.client_id);
                crate::client::die_with_error(&format!("This client has static ranges assigned to it, but the cache is empty. Check file permissions and file system integrity.\nIf the cache has been deleted or is otherwise lost, you have to manually reset your static ranges from the H@H settings page.\nhttps://e-hentai.org/hentaiathome.php?cid={}", cid));
        }

        ch.cache_loaded = true;
        ch.update_stats();
        Ok(ch)
    }

    // --- persistence ---------------------------------------------------------

    fn persistent_lru_file(&self) -> PathBuf {
        crate::settings::with_read(|s| s.data_dir().join("pcache_lru"))
    }

    fn persistent_info_file(&self) -> PathBuf {
        crate::settings::with_read(|s| s.data_dir().join("pcache_info"))
    }

    fn persistent_ages_file(&self) -> PathBuf {
        crate::settings::with_read(|s| s.data_dir().join("pcache_ages"))
    }

    fn load_persistent_data(&mut self) -> bool {
        if !self.persistent_info_file().exists() {
            crate::out::debug("CacheHandler: Missing pcache_info, forcing rescan");
            return false;
        }

        let mut info_checksum = 0;
        let mut ages_hash: Option<String> = None;
        let mut lru_hash: Option<String> = None;

        match crate::tools::get_string_file_contents(&self.persistent_info_file()) {
            Ok(content) => {
                for keyval in content.split('\n') {
                    let mut parts = keyval.splitn(2, '=');
                    let key = parts.next().unwrap_or("");
                    let val = parts.next().unwrap_or("");
                    match key {
                        "cacheCount" => {
                            self.cache_count = val.parse().unwrap_or(0);
                            info_checksum |= 1;
                        }
                        "cacheSize" => {
                            self.cache_size = val.parse().unwrap_or(0);
                            info_checksum |= 2;
                        }
                        "lruClearPointer" => {
                            self.lru_clear_pointer = val.parse().unwrap_or(0);
                            info_checksum |= 4;
                        }
                        "agesHash" => {
                            ages_hash = Some(val.to_string());
                            info_checksum |= 8;
                        }
                        "lruHash" => {
                            lru_hash = Some(val.to_string());
                            info_checksum |= 16;
                        }
                        _ => {}
                    }
                }
            }
            Err(_) => return false,
        }

        // delete the info file early so a partial failure forces a rescan next time
        let _ = std::fs::remove_file(self.persistent_info_file());

        if info_checksum != 31 {
            crate::out::info("CacheHandler: Persistent fields were missing, forcing rescan");
            return false;
        }

        crate::out::info("CacheHandler: All persistent fields found, loading remaining objects");

        let ok = (|| -> Option<()> {
            let ages_file = self.persistent_ages_file();
            let lru_file = self.persistent_lru_file();

            let ah = ages_hash.as_ref()?;
            let lh = lru_hash.as_ref()?;

            if crate::tools::sha1_file(&ages_file)?.ne(ah) {
                crate::out::warning("CacheHandler: Incorrect file hash while reading pcache_ages, forcing rescan");
                return None;
            }
            if crate::tools::sha1_file(&lru_file)?.ne(lh) {
                crate::out::warning("CacheHandler: Incorrect file hash while reading pcache_lru, forcing rescan");
                return None;
            }

            let ages_json = std::fs::read_to_string(&ages_file).ok()?;
            self.static_range_oldest = serde_json::from_str(&ages_json).ok()?;

            let lru_bytes = std::fs::read(&lru_file).ok()?;
            if lru_bytes.len() != LRU_CACHE_SIZE * 2 {
                return None;
            }
            self.lru_cache_table = lru_bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();

            Some(())
        })();

        if ok.is_some() {
            crate::out::info("CacheHandler: Loaded static range ages and LRU cache");
            self.update_stats();
            true
        } else {
            // reset counters to avoid partially loaded state
            self.cache_count = 0;
            self.cache_size = 0;
            self.lru_clear_pointer = 0;
            self.static_range_oldest = HashMap::new();
            false
        }
    }

    fn save_persistent_data(&self) {
        if !self.cache_loaded {
            return;
        }

        let _ = (|| -> std::io::Result<()> {
            let ages_file = self.persistent_ages_file();
            let lru_file = self.persistent_lru_file();

            let ages_json = serde_json::to_string(&self.static_range_oldest)?;
            std::fs::write(&ages_file, ages_json)?;
            let ages_hash = crate::tools::sha1_file(&ages_file).unwrap_or_default();

            let lru_bytes: Vec<u8> = self
                .lru_cache_table
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect();
            std::fs::write(&lru_file, &lru_bytes)?;
            let lru_hash = crate::tools::sha1_file(&lru_file).unwrap_or_default();

            let info = format!(
                "cacheCount={}\ncacheSize={}\nlruClearPointer={}\nagesHash={}\nlruHash={}",
                self.cache_count, self.cache_size, self.lru_clear_pointer, ages_hash, lru_hash
            );
            std::fs::write(self.persistent_info_file(), info)?;
            Ok(())
        })()
        .map_err(|e| {
            crate::out::warning(&format!("CacheHandler: Failed to save persistent data: {}", e));
            e
        });
    }

    fn delete_persistent_data(&self) {
        let _ = std::fs::remove_file(self.persistent_info_file());
        let _ = std::fs::remove_file(self.persistent_ages_file());
        let _ = std::fs::remove_file(self.persistent_lru_file());
    }

    pub fn terminate_cache(&self) {
        crate::out::info("CacheHandler: Saving cache metadata...");
        self.save_persistent_data();
    }

    // --- startup -------------------------------------------------------------

    /// Moves any qualifying files left in the first-level cache directory to
    /// the second level (CacheHandler.startupCacheCleanup).
    fn startup_cache_cleanup(&mut self) {
        let cachedir = crate::settings::with_read(|s| s.cache_dir());
        let l1dirs = match list_sorted_dirs(&cachedir) {
            Some(d) => d,
            None => return,
        };

        let static_range_count = crate::settings::with_read(|s| s.static_range_count);
        if l1dirs.len() as i32 > static_range_count {
            crate::out::warning(&format!(
                "WARNING: There are {} directories in the cache directory, but the server has only assigned us {} static ranges.",
                l1dirs.len(),
                static_range_count
            ));
        }

        for l1 in &l1dirs {
            let l1name = l1.file_name().unwrap().to_string_lossy().into_owned();
            let files = match list_sorted_files(l1) {
                Some(f) => f,
                None => continue,
            };

            for file in files {
                if !file.is_file() {
                    continue;
                }

                let name = file.file_name().unwrap().to_string_lossy().into_owned();

                // only move files with valid fileids
                if !crate::hvfile::is_valid_fileid(&name) {
                    crate::out::debug(&format!("CacheHandler: The file {} was corrupt.", file.display()));
                    let _ = std::fs::remove_file(&file);
                    continue;
                }

                let static_range = &name[0..4];
                if !crate::settings::with_read(|s| s.is_static_range(&name)) {
                    crate::out::debug(&format!("CacheHandler: The file {} was not in an active static range.", file.display()));
                    let _ = std::fs::remove_file(&file);
                    continue;
                }

                let l2dir = cachedir.join(&l1name).join(&static_range[2..4]);
                if crate::tools::check_and_create_dir(&l2dir).is_ok() {
                    let target = l2dir.join(&name);
                    if std::fs::rename(&file, &target).is_err() {
                        let _ = std::fs::copy(&file, &target).and_then(|_| std::fs::remove_file(&file));
                    }
                }
            }
        }

        // second pass check to warn about l1 issues was folded into the loop above
        crate::out::debug("CacheHandler: Finished initial cache cleanup");
    }

    /// CacheHandler.startupInitCache — scans the cache to compute counts and
    /// sizes, initialize the LRU cache, and build the static range age table.
    fn startup_init_cache(&mut self) {
        let verify_cache = crate::settings::with_read(|s| s.verify_cache);

        if verify_cache {
            crate::out::info("CacheHandler: Loading cache with full file verification. Depending on the size of your cache, this can take a long time.");
        } else {
            crate::out::info("CacheHandler: Loading cache...");
        }

        let print_freq: i64 = if verify_cache { 1000 } else { 10000 };
        let recently_accessed_cutoff = now_millis() - 604800000;
        let mut found_static_ranges = 0;

        let cachedir = crate::settings::with_read(|s| s.cache_dir());

        if let Ok(l1entries) = std::fs::read_dir(&cachedir) {
            let mut l1dirs: Vec<PathBuf> = l1entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            l1dirs.sort();

            for l1dir in l1dirs {
                if let Ok(l2entries) = std::fs::read_dir(&l1dir) {
                    let mut l2dirs: Vec<PathBuf> = l2entries
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| p.is_dir())
                        .collect();
                    l2dirs.sort();

                    for l2dir in l2dirs {
                        let files = match list_sorted_files(&l2dir) {
                            Some(f) => f,
                            None => {
                                crate::out::warning(&format!("CacheHandler: Unable to access {}; check permissions and I/O errors.", l2dir.display()));
                                continue;
                            }
                        };

                        let mut files_in_dir = files.len() as i64;

                        if files_in_dir == 0 {
                            let _ = std::fs::remove_dir(&l2dir);
                            continue;
                        }

                        let mut oldest_last_modified = now_millis();

                        for cfile in &files {
                            if !cfile.is_file() {
                                continue;
                            }

                            let hv = crate::hvfile::HVFile::from_file(cfile, if verify_cache {
                                Some(&validate_file_hash)
                            } else {
                                None
                            });

                            let hv = match hv {
                                Some(h) => h,
                                None => {
                                    crate::out::debug(&format!("CacheHandler: The file {} was corrupt.", cfile.display()));
                                    let _ = std::fs::remove_file(cfile);
                                    files_in_dir -= 1;
                                    continue;
                                }
                            };

                            if !crate::settings::with_read(|s| s.is_static_range(&hv.get_fileid())) {
                                crate::out::debug(&format!("CacheHandler: The file {} was not in an active static range.", cfile.display()));
                                let _ = std::fs::remove_file(cfile);
                                files_in_dir -= 1;
                                continue;
                            }

                            self.add_file_to_active_cache(&hv);

                            let file_last_modified = std::fs::metadata(cfile)
                                .and_then(|m| m.modified())
                                .ok()
                                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                                .map(|d| d.as_millis() as i64)
                                .unwrap_or(0);

                            if file_last_modified > recently_accessed_cutoff {
                                // if lastModified is from the last week, mark this as recently accessed in the LRU cache (without updating metadata)
                                self.mark_recently_accessed_inner(&hv, true);
                            }

                            oldest_last_modified = oldest_last_modified.min(file_last_modified);

                            if self.cache_count % print_freq == 0 {
                                crate::out::info(&format!("CacheHandler: Loaded {} files so far...", self.cache_count));
                            }
                        }

                        if files_in_dir < 1 {
                            let _ = std::fs::remove_dir(&l2dir);
                        } else {
                            let static_range = format!(
                                "{}{}",
                                l2dir.parent().unwrap().file_name().unwrap().to_string_lossy(),
                                l2dir.file_name().unwrap().to_string_lossy()
                            );
                            self.static_range_oldest.insert(static_range, oldest_last_modified);

                            found_static_ranges += 1;
                            if found_static_ranges % 100 == 0 {
                                crate::out::info(&format!("CacheHandler: Found {} static ranges with files so far...", found_static_ranges));
                            }
                        }
                    }
                }
            }
        }

        crate::out::info(&format!(
            "CacheHandler: Finished initializing the cache ({} files, {} apparent bytes, {} estimated bytes on disk)",
            self.cache_count,
            self.cache_size,
            self.get_cache_size_with_overhead()
        ));
        crate::out::info(&format!("CacheHandler: Found a total of {} static ranges with files", found_static_ranges));
        self.update_stats();
    }

    // --- accessors / counters --------------------------------------------------

    pub fn get_cache_size_with_overhead(&self) -> u64 {
        // on average, a file will have a wasted slack space (filesystem
        // overhead) of half the blocksize of the storage device
        self.cache_size + (self.cache_count as u64 * crate::settings::with_read(|s| s.filesystem_blocksize)) / 2
    }

    pub fn get_cache_count(&self) -> i64 {
        self.cache_count
    }

    fn update_stats(&self) {
        crate::stats::set_cache_count(self.cache_count);
        crate::stats::set_cache_size(self.get_cache_size_with_overhead());
    }

    fn add_file_to_active_cache(&mut self, hv: &crate::hvfile::HVFile) {
        self.cache_count += 1;
        self.cache_size += hv.get_size();
        self.update_stats();
    }

    // --- pruning -----------------------------------------------------------------

    /// CacheHandler.checkAndPruneCache
    pub fn check_and_prune_cache(&mut self, client: &crate::client::ClientState) {
        let cache_limit = crate::settings::with_read(|s| s.disk_limit_bytes);
        let cache_size_with_overhead = self.get_cache_size_with_overhead();
        let mut bytes_to_free = 0u64;
        let mut fast_delete = false;

        if cache_size_with_overhead > cache_limit {
            // the cache (with overhead) is larger than the limit
            bytes_to_free = WANT_FREE + cache_size_with_overhead - cache_limit;
            fast_delete = true;
        } else if cache_limit - cache_size_with_overhead < WANT_FREE {
            // there is less than 100 MiB available cache space
            bytes_to_free = WANT_FREE - (cache_limit - cache_size_with_overhead);
        }

        crate::out::debug(&format!(
            "CacheHandler: Checked cache space (cacheSize={}, cacheSizeWithOverhead={} cacheLimit={}, cacheFree={})",
            self.cache_size,
            cache_size_with_overhead,
            cache_limit,
            cache_limit - cache_size_with_overhead
        ));

        if bytes_to_free > 0 && self.cache_count > 0 && crate::settings::with_read(|s| s.static_range_count) > 0 {
            let nowtime = now_millis();
            let mut prune_static_range: Option<String> = None;
            let mut oldest_range_age = nowtime;

            for (range, age) in &self.static_range_oldest {
                if *age < oldest_range_age {
                    prune_static_range = Some(range.clone());
                    oldest_range_age = *age;
                }
            }

            let prune_static_range = match prune_static_range {
                Some(r) => r,
                None => {
                    crate::out::warning(&format!("CacheHandler: Failed to find aged static range to prune (oldestRangeAge={})", oldest_range_age));
                    return;
                }
            };

            let cachedir = crate::settings::with_read(|s| s.cache_dir());
            let static_range_dir = cachedir.join(&prune_static_range[0..2]).join(&prune_static_range[2..4]);
            let mut lru_last_modified_prune_cutoff = oldest_range_age;

            if oldest_range_age < nowtime - 15552000000 {
                // oldest file is more than six months old, prune files newer than up to 30 days after this file
                lru_last_modified_prune_cutoff += 2592000000;
            } else if oldest_range_age < nowtime - 7776000000 {
                // oldest file is between three and six months old, prune files newer than up to 7 days after this file
                lru_last_modified_prune_cutoff += 604800000;
            } else if oldest_range_age < nowtime - 2592000000 {
                // oldest file is between one and three months old, prune files newer than up to 3 days after this file
                lru_last_modified_prune_cutoff += 259200000;
            } else {
                // oldest file is less than a month old, prune files newer than up to 1 day after this file
                lru_last_modified_prune_cutoff += 86400000;
            }

            crate::out::debug(&format!("CacheHandler: Trying to free {} bytes, currently scanning range {}", bytes_to_free, prune_static_range));

            if !static_range_dir.is_dir() {
                // we need to remove this, or we will loop forever trying to access this directory
                self.static_range_oldest.remove(&prune_static_range);
                crate::out::warning(&format!("CacheHandler: Removed age cache for missing static range directory {}", static_range_dir.display()));
            } else {
                let files = list_sorted_files(&static_range_dir).unwrap_or_default();
                let mut filecount = files.len() as i64;
                let mut oldest_last_modified = nowtime;

                if filecount > 0 {
                    crate::out::debug(&format!("CacheHandler: Examining {} files with lruLastModifiedPruneCutoff={}", filecount, lru_last_modified_prune_cutoff));

                    for file in &files {
                        // this can potentially take a while, so check for shutdown between each file
                        if client.is_shutting_down() {
                            return;
                        }

                        let last_modified = std::fs::metadata(file)
                            .and_then(|m| m.modified())
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_millis() as i64)
                            .unwrap_or(0);

                        if last_modified < lru_last_modified_prune_cutoff {
                            match crate::hvfile::HVFile::from_fileid(&file.file_name().unwrap().to_string_lossy()) {
                                None => {
                                    crate::out::warning(&format!("CacheHandler: Removed invalid file {}", file.display()));
                                    let _ = std::fs::remove_file(file);
                                }
                                Some(to_remove) => {
                                    self.delete_file_from_cache(&to_remove);
                                    filecount -= 1;
                                    crate::out::debug(&format!(
                                        "CacheHandler: Pruned file {} with lastModified={} size={}, new cacheCount={}",
                                        to_remove.get_fileid(),
                                        last_modified,
                                        to_remove.get_size(),
                                        self.cache_count
                                    ));

                                    if fast_delete {
                                        std::thread::sleep(std::time::Duration::from_millis(100));
                                    } else {
                                        std::thread::sleep(std::time::Duration::from_millis(1000));
                                    }
                                }
                            }
                        } else {
                            oldest_last_modified = oldest_last_modified.min(last_modified);
                        }
                    }
                }

                if filecount > 0 {
                    // update the record with the freshly computed last modified
                    // timestamp; this will usually knock this range back from the front of the queue
                    self.static_range_oldest.insert(prune_static_range.clone(), oldest_last_modified);
                    crate::out::debug(&format!("CacheHandler: Updated age cache for static range {}, new oldestLastModified={}", prune_static_range, oldest_last_modified));
                } else {
                    // all files have been removed from this static range
                    let _ = std::fs::remove_dir(&static_range_dir);
                    self.static_range_oldest.remove(&prune_static_range);
                    crate::out::debug(&format!("CacheHandler: Removed age cache for empty static range directory {}", prune_static_range));
                }
            }

            self.check_frequency.store(0, Ordering::SeqCst);
        } else if cache_limit - cache_size_with_overhead > WANT_FREE * 10 {
            self.check_frequency.store(600, Ordering::SeqCst);
        } else if cache_limit - cache_size_with_overhead > WANT_FREE {
            self.check_frequency.store(60, Ordering::SeqCst);
        } else {
            self.check_frequency.store(10, Ordering::SeqCst);
        }
    }

    pub fn has_free_disk_space(&self) -> bool {
        if crate::settings::with_read(|s| s.skip_free_space_check) {
            return true;
        }

        let cachedir = crate::settings::with_read(|s| s.cache_dir());
        let disk_free_space = crate::tools::free_space(&cachedir).unwrap_or(0);
        let min_remaining = crate::settings::with_read(|s| s.disk_remaining_bytes);

        if disk_free_space < min_remaining.max(WANT_FREE) {
            crate::out::warning(&format!("CacheHandler: Minimum free disk space limit reached ({} bytes free on device)", disk_free_space));
            return false;
        }

        crate::out::debug(&format!("CacheHandler: Disk space constraints met ({} bytes free on device)", disk_free_space));
        true
    }

    pub fn process_blacklist(&mut self, blacklisted: &[String]) {
        crate::out::info("CacheHandler: Looking for and deleting blacklisted files...");
        let mut counter = 0;

        for fileid in blacklisted {
            if let Some(hv_file) = crate::hvfile::HVFile::from_fileid(fileid) {
                let file = hv_file.get_local_file_path();
                if file.exists() {
                    self.delete_file_from_cache(&hv_file);
                    crate::out::debug(&format!("CacheHandler: Removed blacklisted file {}", fileid));
                    counter += 1;
                }
            }
        }

        crate::out::info(&format!("CacheHandler: {} blacklisted files were removed.", counter));
    }

    // --- file import/removal -------------------------------------------------------

    /// Used to add proxied files to cache. Assumes tempFile has been validated.
    pub fn import_file_to_cache(&mut self, temp_file: &Path, hv_file: &crate::hvfile::HVFile) -> bool {
        if self.move_file_to_cache_dir(temp_file, hv_file) {
            self.add_file_to_active_cache(hv_file);
            self.mark_recently_accessed_inner(hv_file, true);

            // check that the static range oldest timestamp cache has an entry for this static range
            let static_range = hv_file.get_static_range();
            if !self.static_range_oldest.contains_key(&static_range) {
                crate::out::debug(&format!("CacheHandler: Created staticRangeOldest entry for {}", static_range));
                self.static_range_oldest.insert(static_range, now_millis());
            }
            return true;
        }
        false
    }

    pub fn delete_file_from_cache(&mut self, to_remove: &crate::hvfile::HVFile) {
        let file = to_remove.get_local_file_path();

        if file.exists() {
            let _ = std::fs::remove_file(&file);
            self.cache_count -= 1;
            self.cache_size = self.cache_size.saturating_sub(to_remove.get_size());
            self.update_stats();
        }
    }

    fn move_file_to_cache_dir(&mut self, file: &Path, hv_file: &crate::hvfile::HVFile) -> bool {
        let to_file = hv_file.get_local_file_path();

        if let Some(parent) = to_file.parent() {
            if crate::tools::check_and_create_dir(parent).is_err() {
                crate::out::warning(&format!("CacheHandler: Encountered exception when moving file {}", file.display()));
                return false;
            }
        }

        if std::fs::rename(file, &to_file).is_err() {
            // moving failed, let's try copying
            if std::fs::copy(file, &to_file).is_ok() {
                let _ = std::fs::remove_file(file);
            }
        }

        if to_file.exists() {
            crate::out::debug(&format!("CacheHandler: Imported file {} as {}", file.display(), hv_file.get_fileid()));
            true
        } else {
            crate::out::warning(&format!("CacheHandler: Failed to move file {}", file.display()));
            false
        }
    }

    // --- LRU -----------------------------------------------------------------------

    /// Called every 10 seconds; clearing 17 shorts per call means each element
    /// lives up to a week.
    pub fn cycle_lru_cache_table(&mut self) {
        let clear_until = LRU_CACHE_SIZE.min(self.lru_clear_pointer + 17);

        while self.lru_clear_pointer < clear_until {
            self.lru_cache_table[self.lru_clear_pointer] = 0;
            self.lru_clear_pointer += 1;
        }

        if clear_until >= LRU_CACHE_SIZE {
            self.lru_clear_pointer = 0;
        }
    }

    /// Returns true if the file was newly marked (not previously marked).
    pub fn mark_recently_accessed(&mut self, hv_file: &crate::hvfile::HVFile) -> bool {
        self.mark_recently_accessed_inner(hv_file, false)
    }

    fn mark_recently_accessed_inner(&mut self, hv_file: &crate::hvfile::HVFile, skip_meta_update: bool) -> bool {
        // lruCacheTable holds 16^5 = 1048576 shorts of 16 bits each.
        // we skip the first four nibbles (bit 0-15) of the hash due to static
        // range grouping, use nibbles 5-9 (bit 16-35) for the array index, and
        // the tenth nibble (bit 36-39) to select the bit.
        let fileid = hv_file.get_fileid();

        if fileid.len() < 10 {
            return false;
        }

        let hex_val = |s: &str| u64::from_str_radix(s, 16).ok();
        let array_index = match hex_val(&fileid[4..9]) {
            Some(v) => v as usize,
            None => return false,
        };
        let bit_index = match hex_val(&fileid[9..10]) {
            Some(v) => v,
            None => return false,
        };
        let bit_mask: u16 = 1 << bit_index;

        let mark_file = (self.lru_cache_table[array_index] & bit_mask) == 0;

        if mark_file {
            self.lru_cache_table[array_index] |= bit_mask;
        }

        if mark_file && !skip_meta_update {
            let file = hv_file.get_local_file_path();
            let nowtime = now_millis();

            let last_modified = std::fs::metadata(&file)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);

            if last_modified < nowtime - 604800000 {
                let target = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_millis(nowtime as u64);
                if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&file) {
                    let _ = f.set_times(std::fs::FileTimes::new().set_modified(target));
                }
            }
        }

        mark_file
    }

    /// Only allow one file to be verified every two seconds, to avoid CPU spikes.
    pub fn is_file_verification_on_cooldown(&mut self) -> bool {
        let nowtime = now_millis();

        if self.last_file_verification > nowtime - 2000 {
            return true;
        }

        self.last_file_verification = nowtime;
        false
    }
}

/// FileValidator.validateFile
pub fn validate_file_hash(path: &PathBuf, expected_sha1: &str) -> bool {
    crate::tools::sha1_file(path)
        .map(|h| h == expected_sha1)
        .unwrap_or(false)
}

fn list_sorted_files(dir: &Path) -> Option<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
    files.sort();
    Some(files)
}

fn list_sorted_dirs(dir: &Path) -> Option<Vec<PathBuf>> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    dirs.sort();
    Some(dirs)
}
