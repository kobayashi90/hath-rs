//! HentaiAtHomeClient.java + ClientAPI.java — global client state, startup,
//! the master scheduling loop, and shutdown handling.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

pub struct ClientState {
    pub shutdown: AtomicBool,
    pub report_shutdown: AtomicBool,
    pub fast_shutdown: AtomicBool,
    pub suspended_until: Mutex<i64>,
    pub do_cert_refresh: AtomicBool,
    pub gallery_downloader_running: AtomicBool,
    pub cache: Mutex<crate::cache::CacheHandler>,
    pub server: Mutex<Option<crate::httpd::ServerHandle>>,
    pub server_shared: Mutex<Option<Arc<crate::httpd::ServerShared>>>,
}

static CLIENT: OnceLock<Arc<ClientState>> = OnceLock::new();

/// The last critical error that triggered a shutdown (die_with_error), for
/// the shutdown path to log — mirrors the Java shutdown(error) parameter.
pub static DIE_ERROR: Mutex<Option<String>> = Mutex::new(None);

pub fn global() -> Arc<ClientState> {
    CLIENT.get().expect("client not initialized").clone()
}

/// Lock-free-ish helper for hot paths that only have the global client.
pub fn global_cache() -> std::sync::MutexGuard<'static, crate::cache::CacheHandler> {
    let leaked: &'static Arc<ClientState> = CLIENT.get().expect("client not initialized");
    leaked.cache.lock().unwrap()
}

impl ClientState {
    fn new_empty() -> ClientState {
        ClientState {
            shutdown: AtomicBool::new(false),
            report_shutdown: AtomicBool::new(false),
            fast_shutdown: AtomicBool::new(false),
            suspended_until: Mutex::new(0),
            do_cert_refresh: AtomicBool::new(false),
            gallery_downloader_running: AtomicBool::new(false),
            cache: Mutex::new(crate::cache::CacheHandler::empty()),
            server: Mutex::new(None),
            server_shared: Mutex::new(None),
        }
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    pub fn is_suspended(&self) -> bool {
        let until = *self.suspended_until.lock().unwrap();
        until > now_millis()
    }

    pub fn set_fast_shutdown(&self) {
        crate::out::flush_logs();
        self.fast_shutdown.store(true, Ordering::SeqCst);
    }

    pub fn set_cert_refresh(&self) {
        self.do_cert_refresh.store(true, Ordering::SeqCst);
    }

    /// Returns (newly_marked, verification_cooldown) for the inline file
    /// integrity check done while serving.
    pub fn mark_recently_accessed(&self, hv: &crate::hvfile::HVFile) -> (bool, bool) {
        let mut cache = self.cache.lock().unwrap();
        let marked = cache.mark_recently_accessed(hv);
        let cooldown = cache.is_file_verification_on_cooldown();
        (marked, cooldown)
    }

    /// HentaiAtHomeClient.suspendMasterThread
    pub async fn suspend_master_thread(&self, suspend_time: i64) -> bool {
        let now = now_millis();
        let should = {
            let mut until = self.suspended_until.lock().unwrap();
            if suspend_time > 0 && suspend_time <= 86400 && *until < now {
                *until = now + suspend_time * 1000;
                true
            } else {
                false
            }
        };

        if should {
            crate::stats::program_suspended();
            crate::out::debug(&format!("Master thread suppressed for {} seconds.", suspend_time));
            crate::rpc::notify_suspend().await
        } else {
            false
        }
    }

    /// HentaiAtHomeClient.resumeMasterThread
    pub async fn resume_master_thread(&self) -> bool {
        *self.suspended_until.lock().unwrap() = 0;
        crate::stats::program_resumed();
        crate::rpc::notify_resume().await
    }

    /// HentaiAtHomeClient.startDownloader
    pub async fn start_downloader(&self) {
        if !self.gallery_downloader_running.swap(true, Ordering::SeqCst) {
            crate::gallery::GalleryDownloader::start(global());
        }
    }
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

// global helpers used by servercmd handlers (Java reaches the client through
// statics; we keep the same shape)
pub fn start_downloader_global() {
    let client = global();
    tokio::spawn(async move {
        client.start_downloader().await;
    });
}

pub fn set_cert_refresh_global() {
    global().set_cert_refresh();
}

/// HentaiAtHomeClient.dieWithError — critical error path.
///
/// Synchronous and exit-free: it flags the shutdown and records the error;
/// whoever observes the shutdown (the master loop, or an early-startup check
/// in run()) then performs the graceful shutdown. This mirrors the Java
/// shutdown coordination without racing an exiting tokio runtime.
pub fn die_with_error(error: &str) {
    crate::out::error(&format!("Critical Error: {}", error));
    crate::stats::set_program_status("Died");

    *DIE_ERROR.lock().unwrap() = Some(error.to_string());
    crate::settings::SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);

    if let Some(client) = CLIENT.get() {
        client.shutdown.store(true, Ordering::SeqCst);
        // note: report_shutdown is deliberately NOT set here — Java's
        // dieWithError() only notifies the server if startup completed
        // (reportShutdown is set after a successful client_start), so a fatal
        // error before that point shuts down silently
    } else {
        std::process::exit(0);
    }
}

/// Runs the graceful shutdown if a shutdown was requested, then exits the
/// process (from_shutdown_hook=false semantics). Call from run() at every
/// early-exit checkpoint and when the master loop ends.
async fn finish_shutdown(client: &Arc<ClientState>) -> ! {
    let err = DIE_ERROR.lock().unwrap().take();
    shutdown(client, false, err).await;
}

async fn start_http_server(client: &Arc<ClientState>) -> bool {
    let shared = crate::httpd::ServerShared::new(client.clone());
    let port = crate::settings::with_read(|s| s.client_port);

    match crate::httpd::start_connection_listener(port, shared).await {
        Ok(handle) => {
            *client.server.lock().unwrap() = Some(handle);
            if let Some(s) = client.server_shared.lock().unwrap().as_ref() {
                s.allow_normal_connections();
            }
            true
        }
        Err(_) => false,
    }
}

async fn start_http_server_fresh(client: &Arc<ClientState>) -> bool {
    let shared = crate::httpd::ServerShared::new(client.clone());
    let port = crate::settings::with_read(|s| s.client_port);

    match crate::httpd::start_connection_listener(port, shared).await {
        Ok(handle) => {
            *client.server.lock().unwrap() = Some(handle);
            true
        }
        Err(_) => false,
    }
}

/// HTTPServer.startConnectionListener failing path resets allowNormalConnections
/// in the Java code so connections are not rejected during diagnosis.
fn allow_normal_connections_on(client: &Arc<ClientState>) {
    if let Some(s) = client.server_shared.lock().unwrap().as_ref() {
        s.allow_normal_connections();
    }
}

/// HentaiAtHomeClient.httpServerShutdown — waits for open connections to drain.
async fn http_server_shutdown(client: &Arc<ClientState>, restart: bool) {
    // the original sleeps 5 seconds before closing the listener
    tokio::time::sleep(Duration::from_secs(5)).await;

    let handle = client.server.lock().unwrap().take();
    if let Some(handle) = &handle {
        handle.stop();
    }

    let max_wait_cycles = 25;
    let mut close_wait_cycles = 0;
    while close_wait_cycles < max_wait_cycles && crate::stats::get_open_connections() > 0 {
        close_wait_cycles += 1;
        tokio::time::sleep(Duration::from_secs(1)).await;

        if close_wait_cycles % 5 == 0 {
            crate::out::info(&format!(
                "Waiting for {} request(s) to finish; will wait for another {} seconds",
                crate::stats::get_open_connections(),
                max_wait_cycles - close_wait_cycles
            ));
        }
    }

    if let Some(mut handle) = handle {
        handle.wait_terminated().await;
    }

    if !restart {
        *client.server.lock().unwrap() = None;
        *client.server_shared.lock().unwrap() = None;
    }
}

/// HentaiAtHomeClient.run — startup + master loop.
pub async fn run(args: Vec<String>) {
    // create the client state first so die_with_error works during startup
    // (Settings.setActiveClient happens before parseArgs in the Java code too)
    let client = Arc::new(ClientState::new_empty());
    let _ = CLIENT.set(client.clone());

    crate::settings::parse_args(&args);
    if crate::settings::initialize_directories().is_err() {
        crate::out::error("Could not create program directories. Check file access permissions and free disk space.");
        std::process::exit(-1);
    }

    crate::out::start_loggers(
        &crate::settings::with_read(|s| s.log_dir()),
        crate::settings::with_read(|s| s.disable_logs),
    );
    crate::out::info(&format!(
        "Hentai@Home {} (Build {}, hath-rs) starting up\n",
        crate::settings::CLIENT_VERSION,
        crate::settings::CLIENT_BUILD
    ));
    crate::out::info("Copyright (c) 2008-2026, E-Hentai.org - all rights reserved.");
    crate::out::info("This software comes with ABSOLUTELY NO WARRANTY. This is free software, and you are welcome to modify and redistribute it under the GPL v3 license.\n");

    crate::stats::reset_stats();
    crate::stats::track_bytes_sent_history();

    crate::settings::load_client_login_from_file();

    if !crate::settings::with_read(|s| s.login_credentials_are_syntax_valid()) {
        crate::settings::prompt_for_id_and_key();
    }

    // handles notifications and other communication with the Hentai@Home server
    crate::rpc::load_client_settings_from_server().await;

    if client.is_shutting_down() {
        finish_shutdown(&client).await;
    }

    crate::stats::set_program_status("Initializing cache handler...");

    {
        // manages the files in the cache; runs blocking since the scan can take
        // a long time on big caches
        let c = client.clone();
        let result = tokio::task::spawn_blocking(move || crate::cache::CacheHandler::new(c)).await;

        match result {
            Ok(Ok(cache)) => {
                *client.cache.lock().unwrap() = cache;
            }
            Ok(Err(ioe)) => {
                client.set_fast_shutdown();
                die_with_error(&format!("{}", ioe));
            }
            Err(_) => {
                client.set_fast_shutdown();
                die_with_error("CacheHandler panicked during initialization");
            }
        }
    }

    if client.is_shutting_down() {
        finish_shutdown(&client).await;
    }

    // if something causes the client to terminate after this point, we want
    // the cache to be shut down cleanly to store the state (Java registers a
    // ShutdownHook here; we run shutdown from the signal handler instead)
    let sig_client = client.clone();
    tokio::spawn(async move {
        let sigint = tokio::signal::ctrl_c();
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

        tokio::select! {
            _ = sigint => {},
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => { s.recv().await; },
                    None => std::future::pending::<()>().await,
                }
            } => {},
        }

        crate::out::info("Received termination signal.");
        shutdown(&sig_client, false, None).await;
    });

    crate::stats::set_program_status("Starting HTTP server...");

    if !start_http_server_fresh(&client).await {
        client.set_fast_shutdown();
        die_with_error("Failed to initialize HTTPServer");
        finish_shutdown(&client).await;
    }

    // the Java startConnectionListener catch clause re-enables normal
    // connections before returning false, so clients can diagnose issues
    allow_normal_connections_on(&client);

    crate::stats::set_program_status("Sending startup notification...");
    crate::out::info("Notifying the server that we have finished starting up the client...");

    if !crate::rpc::notify_start().await {
        client.set_fast_shutdown();
        crate::out::info("Startup notification failed.");

        // Java keeps the process alive here (the still-running accept thread
        // holds the JVM open) so the user can diagnose firewall and port
        // forwarding issues; Ctrl+C shuts it down without notifying the server
        // since we never registered as started.
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                finish_shutdown(&client).await;
            }
        }
    }

    {
        let shared = client.server_shared.lock().unwrap().clone();
        if let Some(s) = shared {
            s.allow_normal_connections();
        }
    }

    client.report_shutdown.store(true, Ordering::SeqCst);

    if crate::settings::with_read(|s| s.warn_new_client) {
        crate::out::warning("A new client version is available. Please download it from http://hentaiathome.net/ at your convenience.");
    }

    if client.cache.lock().unwrap().get_cache_count() < 1 {
        crate::out::info("IMPORTANT: Your cache does not yet contain any files. You will not see any traffic for some time.");
        crate::out::info("For a brand new client, it can take several days to a few weeks before your client has any notable traffic.");
    }

    // check if we're in an active schedule
    crate::rpc::refresh_server_settings().await;

    crate::stats::reset_bytes_sent_history();
    crate::stats::program_started();

    // initial blacklist processing (3 days delta)
    {
        let blacklisted = crate::rpc::get_blacklist(259200).await;
        if let Some(bl) = blacklisted {
            client.cache.lock().unwrap().process_blacklist(&bl);
        }
    }

    // spawn the CachePruner equivalent
    {
        let c = client.clone();
        tokio::spawn(pruner_loop(c));
    }

    *client.suspended_until.lock().unwrap() = 0;
    let mut thread_skip_counter: u64 = 1;
    let mut last_thread_time: u64 = 0;

    crate::out::info("Startup completed successfully. Starting normal operation");

    while !client.is_shutting_down() {
        // this toggle prevents the thread from interrupting itself in case an
        // error triggers a shutdown from the main thread
        let sleeptime = Duration::from_millis((10000 - last_thread_time).clamp(1000, 10000));
        tokio::time::sleep(sleeptime).await;

        let start_time = now_millis();

        if !client.is_shutting_down() && *client.suspended_until.lock().unwrap() < now_millis() {
            crate::stats::set_program_status("Running");

            if *client.suspended_until.lock().unwrap() > 0 {
                client.resume_master_thread().await;
            }

            if client.do_cert_refresh.load(Ordering::SeqCst) {
                crate::out::info("Doing internal restart of HTTP server to refresh certs");

                if !crate::rpc::notify_suspend().await {
                    crate::out::warning("Failed to contact server to suspend client traffic; will retry");
                } else {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    http_server_shutdown(&client, true).await;

                    let mut restart_timeout = 0;
                    loop {
                        crate::out::info(&format!(
                            "Waiting for HTTPServer thread to fully terminate...{}",
                            if restart_timeout > 1 { format!(" (waited {} seconds)", restart_timeout * 5) } else { String::new() }
                        ));
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        let done = client
                            .server
                            .lock()
                            .unwrap()
                            .as_mut()
                            .map(|h| h.is_finished())
                            .unwrap_or(true);
                        if done || restart_timeout >= 60 {
                            break;
                        }
                        restart_timeout += 1;
                    }

                    tokio::time::sleep(Duration::from_secs(1)).await;

                    if !start_http_server_fresh(&client).await {
                        client.set_fast_shutdown();
                        die_with_error("Failed to reinitialize HTTPServer");
                        // break (not return) so the graceful shutdown below
                        // still saves the cache metadata
                        break;
                    }

                    allow_normal_connections_on(&client);
                    crate::rpc::still_alive_test(true);

                    client.do_cert_refresh.store(false, Ordering::SeqCst);
                    crate::out::info("Internal HTTP server was successfully restarted");
                }
            } else if thread_skip_counter % 11 == 0 {
                crate::rpc::still_alive_test(false);
            }

            if thread_skip_counter % 30 == 1 {
                if crate::settings::with_read(|s| s.server_time_delta).abs() > 86400 {
                    crate::out::warning("Your system time seems to be off by more than 24 hours. You should shut down the client and correct your system time to ensure correct operation.");
                }

                let cert_expired = client
                    .server_shared
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(|s| s.is_cert_expired())
                    .unwrap_or(false);

                if cert_expired {
                    die_with_error("Either the system clock is significantly wrong, or something has gone wrong with certificate renewal. Check your system clock and internet connection, then restart the client manually.");
                    break;
                }
            }

            if thread_skip_counter % 6 == 2 {
                if let Some(shared) = client.server_shared.lock().unwrap().as_ref() {
                    shared.prune_flood_control_table();
                }
            }

            if thread_skip_counter % 1440 == 1439 {
                crate::settings::with(|s| s.clear_rpc_server_failure());
            }

            if thread_skip_counter % 2160 == 2159 {
                let blacklisted = crate::rpc::get_blacklist(43200).await;
                if let Some(bl) = blacklisted {
                    client.cache.lock().unwrap().process_blacklist(&bl);
                }
            }

            client.cache.lock().unwrap().cycle_lru_cache_table();

            crate::stats::shift_bytes_sent_history();

            thread_skip_counter += 1;
        }

        last_thread_time = (now_millis() - start_time).max(0) as u64;
    }

    // graceful end: a shutdown was requested (signal handler or die_with_error)
    finish_shutdown(&client).await;
}

/// CachePruner.run — 1-second maintenance loop for cache size and disk space.
async fn pruner_loop(client: Arc<ClientState>) {
    // tick counters are threaded through the blocking task (returned at the
    // end of each pass) — a `move` closure would otherwise copy them fresh
    // every iteration and they would never accumulate.
    let mut ticks: (i64, i64) = (0, 0);

    loop {
        if client.is_shutting_down() {
            break;
        }

        // run the (potentially slow) maintenance in a blocking task
        let c = client.clone();
        let (mut cache_check_ticks, mut disk_check_ticks) = ticks;
        let result = tokio::task::spawn_blocking(move || {
            let cache_limit = crate::settings::with_read(|s| s.disk_limit_bytes);
            let (cache_size, check_frequency, is_shutting_down) = {
                let cache = c.cache.lock().unwrap();
                (
                    cache.get_cache_size_with_overhead(),
                    cache.check_frequency.load(Ordering::SeqCst),
                    c.is_shutting_down(),
                )
            };

            if is_shutting_down {
                return (cache_check_ticks, disk_check_ticks);
            }

            if cache_size > cache_limit {
                crate::out::info(&format!(
                    "CacheHandler: Cache is currently {:.3}% over the limit, aggressively pruning until the limit is met",
                    (100.0 * cache_size as f64 / cache_limit as f64) - 100.0
                ));
                c.cache.lock().unwrap().check_and_prune_cache(&c);
            } else {
                cache_check_ticks += 1;
                if cache_check_ticks > check_frequency {
                    c.cache.lock().unwrap().check_and_prune_cache(&c);
                    cache_check_ticks = 0;
                }

                disk_check_ticks += 1;
                if disk_check_ticks > 300 {
                    if !c.cache.lock().unwrap().has_free_disk_space() {
                        // disk is full and it's not on us. the Java code comments
                        // "time to shut down so we don't add to the damage" but
                        // historically does not actually shut down here.
                    }
                    disk_check_ticks = 0;
                }
            }

            (cache_check_ticks, disk_check_ticks)
        })
        .await;

        if let Ok(t) = result {
            ticks = t;
        }

        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    crate::out::debug("CacheHandler: Pruner thread exited due to client shutdown");
}

/// HentaiAtHomeClient.shutdown
pub async fn shutdown(client: &Arc<ClientState>, from_shutdown_hook: bool, shutdown_error_message: Option<String>) -> ! {
    static SHUTDOWN_STARTED: AtomicBool = AtomicBool::new(false);
    if SHUTDOWN_STARTED.swap(true, Ordering::SeqCst) {
        // Java's second shutdown() call is a no-op (`if(!shutdown)` guard) and
        // the first one owns the process. Exiting here would kill an in-flight
        // shutdown mid-save (a real race: the diagnostic Ctrl+C wait and the
        // signal handler both reach this point on SIGINT), so wait it out
        // instead — the first caller always ends in process exit.
        let _ = from_shutdown_hook;
        std::future::pending::<()>().await;
        unreachable!("shutdown never returns");
    }

    crate::out::flush_logs();
    crate::out::info("Shutting down...");

    if client.report_shutdown.load(Ordering::SeqCst) {
        crate::rpc::notify_shutdown().await;

        if !client.fast_shutdown.load(Ordering::SeqCst) {
            crate::out::info("Shutdown in progress - please wait up to 30 seconds");
            http_server_shutdown(client, false).await;
        }
    }

    // one in a hundred times, the original shows you the good cat
    if crate::settings::rand_u32() % 100 == 0 {
        crate::out::info(CAT_ART);
    } else {
        let farewells = ["I don't hate you", "Whyyyyyyyy...", "No hard feelings", "Your business is appreciated", "Good-night"];
        crate::out::info(farewells[(crate::settings::rand_u32() % farewells.len() as u32) as usize]);
    }

    {
        let cache = client.cache.lock().unwrap();
        cache.terminate_cache();
    }

    if let Some(msg) = shutdown_error_message {
        crate::out::error(&msg);
    }

    crate::out::disable_logging();

    if !from_shutdown_hook {
        std::process::exit(0);
    } else {
        // from_shutdown_hook: the caller is a signal context; park forever
        std::future::pending::<()>().await;
        unreachable!();
    }
}

const CAT_ART: &str = r"                             .,---.
                           ,/XM#MMMX;,
                         -%##########M%,
                        -@######%  $###@=
         .--,         -H#######$   $###M:
      ,;$M###MMX;     .;##########$;HM###X=
    ,/@##########H=      ;################+
   -+#############M/,      %##############+
   %M###############=      /##############:
   H################      .M#############;.
   @###############M      ,@###########M:.
   X################,      -$=X#######@:
   /@##################%-     +######$-
   .;##################X     .X#####+,
    .;H################/     -X####+.
      ,;X##############,       .MM/
         ,:+$H@M#######M#$-    .$$=
              .,-=;+$@###X:    ;/=.
                     .,/X$;   .::,
                         .,    ..    ";
