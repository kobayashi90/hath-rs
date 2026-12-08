//! Client settings and server-pushed configuration, ported from Settings.java.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Mutex, OnceLock, RwLock};

pub const CLIENT_BUILD: i32 = 181;
pub const CLIENT_VERSION: &str = "1.6.6";
pub const CLIENT_KEY_LENGTH: usize = 20;
pub const MAX_KEY_TIME_DRIFT: i64 = 300;
pub const MAX_CONNECTION_BASE: i32 = 20;
pub const TCP_PACKET_SIZE: usize = 1460;

/// The RPC protocol is plain HTTP in the original, not HTTPS.
pub const CLIENT_RPC_PROTOCOL: &str = "http://";
pub const CLIENT_RPC_HOST: &str = "rpc.hentaiathome.net";
pub const CLIENT_LOGIN_FILENAME: &str = "client_login";
pub const CONTENT_TYPE_DEFAULT: &str = "text/html; charset=iso-8859-1";

#[derive(Clone, Debug)]
pub struct Settings {
    pub client_id: i64,
    pub client_key: String,
    pub client_host: String,
    pub client_port: u16,
    pub throttle_bytes: u64,
    pub override_conns: i32,
    pub server_time_delta: i64,
    pub max_allowed_file_size: u64,
    pub max_filename_length: usize,
    pub disk_limit_bytes: u64,
    pub disk_remaining_bytes: u64,
    pub filesystem_blocksize: u64,

    pub verify_cache: bool,
    pub rescan_cache: bool,
    pub skip_free_space_check: bool,
    pub warn_new_client: bool,
    pub use_less_memory: bool,
    pub disable_bwm: bool,
    pub disable_download_bwm: bool,
    pub disable_file_verification: bool,
    pub disable_logs: bool,
    pub flush_logs: bool,
    pub disable_ip_origin_check: bool,
    pub disable_flood_control: bool,

    pub data_dir: String,
    pub log_dir: String,
    pub cache_dir: String,
    pub temp_dir: String,
    pub download_dir: String,

    pub rpc_path: String,
    pub rpc_server_port: u16,
    pub rpc_servers: Vec<IpAddr>,
    pub rpc_server_current: Option<String>,
    pub rpc_server_last_failed: Option<String>,

    pub image_proxy_type: Option<String>,
    pub image_proxy_host: Option<String>,
    pub image_proxy_port: u16,

    pub static_ranges: std::collections::HashSet<String>,
    pub static_range_count: i32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            client_id: 0,
            client_key: String::new(),
            client_host: String::new(),
            client_port: 0,
            throttle_bytes: 0,
            override_conns: 0,
            server_time_delta: 0,
            max_allowed_file_size: 1073741824,
            max_filename_length: 125,
            disk_limit_bytes: 0,
            disk_remaining_bytes: 0,
            filesystem_blocksize: 4096,
            verify_cache: false,
            rescan_cache: false,
            skip_free_space_check: false,
            warn_new_client: false,
            use_less_memory: false,
            disable_bwm: false,
            disable_download_bwm: false,
            disable_file_verification: false,
            disable_logs: false,
            flush_logs: false,
            disable_ip_origin_check: false,
            disable_flood_control: false,
            data_dir: "data".into(),
            log_dir: "log".into(),
            cache_dir: "cache".into(),
            temp_dir: "tmp".into(),
            download_dir: "download".into(),
            rpc_path: "16/rpc?".into(),
            rpc_server_port: 80,
            rpc_servers: Vec::new(),
            rpc_server_current: None,
            rpc_server_last_failed: None,
            image_proxy_type: None,
            image_proxy_host: None,
            image_proxy_port: 0,
            static_ranges: std::collections::HashSet::new(),
            static_range_count: 0,
        }
    }
}

impl Settings {
    pub fn data_dir(&self) -> PathBuf {
        PathBuf::from(&self.data_dir)
    }
    pub fn log_dir(&self) -> PathBuf {
        PathBuf::from(&self.log_dir)
    }
    pub fn cache_dir(&self) -> PathBuf {
        PathBuf::from(&self.cache_dir)
    }
    pub fn temp_dir(&self) -> PathBuf {
        PathBuf::from(&self.temp_dir)
    }
    pub fn download_dir(&self) -> PathBuf {
        PathBuf::from(&self.download_dir)
    }

    pub fn server_time(&self) -> i64 {
        now_unix() + self.server_time_delta
    }

    pub fn login_credentials_are_syntax_valid(&self) -> bool {
        self.client_id > 0
            && self.client_key.len() == CLIENT_KEY_LENGTH
            && self
                .client_key
                .chars()
                .all(|c| c.is_ascii_alphanumeric())
    }

    pub fn max_connections(&self) -> i32 {
        if self.override_conns > 0 {
            self.override_conns
        } else {
            // throttle_bytes was changed to a required value several years ago
            MAX_CONNECTION_BASE + (self.throttle_bytes as i64 / 10000).min(480) as i32
        }
    }

    pub fn is_static_range(&self, fileid: &str) -> bool {
        if fileid.len() < 4 {
            return false;
        }
        self.static_ranges.contains(&fileid[..4])
    }

    pub fn is_image_proxy_enabled(&self) -> bool {
        self.image_proxy_host.is_some()
    }

    pub fn get_image_proxy_type(&self) -> String {
        self.image_proxy_type.clone().unwrap_or_else(|| "socks".into())
    }

    pub fn get_image_proxy_port(&self) -> u16 {
        if self.image_proxy_port == 0 {
            match self.get_image_proxy_type().as_str() {
                "socks" => return 1080,
                "http" => return 8080,
                _ => {}
            }
        }
        self.image_proxy_port
    }

    /// Returns an ureq-compatible proxy URL, or None.
    pub fn image_proxy_url(&self) -> Option<String> {
        if !self.is_image_proxy_enabled() {
            return None;
        }
        let host = self.image_proxy_host.clone().unwrap();
        Some(format!(
            "{}://{}:{}",
            self.get_image_proxy_type(),
            host,
            self.get_image_proxy_port()
        ))
    }

    /// Settings.isValidRPCServer
    pub fn is_valid_rpc_server(&self, addr: IpAddr) -> bool {
        if self.disable_ip_origin_check {
            return true;
        }
        self.rpc_servers.iter().any(|s| *s == addr)
    }

    /// Settings.getRPCServerHost — selects among the rpc servers, avoiding the
    /// last failed one.
    pub fn get_rpc_server_host(&mut self) -> String {
        if self.rpc_server_current.is_none() {
            if self.rpc_servers.is_empty() {
                return CLIENT_RPC_HOST.to_string();
            }

            if self.rpc_servers.len() == 1 {
                self.rpc_server_current = Some(self.rpc_servers[0].to_string().to_lowercase());
            } else {
                let mut selector = rand_int() as usize % self.rpc_servers.len();
                let scan_direction: i32 = if rand_bool() { -1 } else { 1 };

                loop {
                    let candidate = self.rpc_servers
                        [(selector + self.rpc_servers.len()) % self.rpc_servers.len()]
                        .to_string()
                        .to_lowercase();

                    if let Some(failed) = &self.rpc_server_last_failed {
                        if &candidate == failed {
                            crate::out::debug(&format!("{} was marked as last failed", failed));
                            selector = (selector as i32 + scan_direction).rem_euclid(self.rpc_servers.len() as i32) as usize;
                            continue;
                        }
                    }

                    self.rpc_server_current = Some(candidate);
                    break;
                }
            }
        }

        let host = self.rpc_server_current.clone().unwrap();
        if self.rpc_server_port == 80 {
            host
        } else {
            format!("{}:{}", host, self.rpc_server_port)
        }
    }

    pub fn clear_rpc_server_failure(&mut self) {
        if self.rpc_server_last_failed.is_some() {
            // to avoid long-term uneven loads on the RPC servers in case one of
            // them goes down for a bit, we run this occasionally to clear the failure
            crate::out::debug("Cleared rpcServerLastFailed");
            self.rpc_server_last_failed = None;
            self.rpc_server_current = None;
        }
    }

    pub fn mark_rpc_server_failure(&mut self, fail_host: &str) {
        if self.rpc_server_current.is_some() {
            crate::out::debug(&format!("Marking {} as rpcServerLastFailed", fail_host));
            self.rpc_server_last_failed = Some(fail_host.to_string());
            self.rpc_server_current = None;
        }
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Parses an InetAddress the way the JVM does: IPv6-mapped IPv4 literals
/// ("::ffff:1.2.3.4") become plain IPv4 addresses, so URL parsing (which the
/// JVM tolerates but url/ureq does not) and IP comparisons behave the same.
pub fn parse_inet_address(s: &str) -> Result<IpAddr, ()> {
    let t = s.trim();
    if let Some(v4part) = t.strip_prefix("::ffff:") {
        if let Ok(v4) = v4part.parse::<std::net::Ipv4Addr>() {
            return Ok(IpAddr::V4(v4));
        }
    }
    t.parse::<IpAddr>().map_err(|_| ())
}

// --- tiny RNG without extra dependencies -----------------------------------

fn rng_state() -> &'static Mutex<u64> {
    static RNG: OnceLock<Mutex<u64>> = OnceLock::new();
    RNG.get_or_init(|| {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64 ^ (d.as_secs() << 20))
            .unwrap_or(0x9e3779b97f4a7c15)
            ^ (std::process::id() as u64) << 32;
        Mutex::new(seed | 1)
    })
}

pub fn rand_u32() -> u32 {
    let mut st = rng_state().lock().unwrap();
    // xorshift64*
    let mut x = *st;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *st = x;
    (x.wrapping_mul(0x2545F4914F6CDD1D) >> 32) as u32
}

pub fn rand_int() -> i32 {
    rand_u32() as i32
}

pub fn rand_bool() -> bool {
    rand_u32() & 1 == 1
}

// --- global access -----------------------------------------------------------

static SETTINGS: OnceLock<RwLock<Settings>> = OnceLock::new();

pub fn global() -> &'static RwLock<Settings> {
    SETTINGS.get_or_init(|| RwLock::new(Settings::default()))
}

pub fn read() -> Settings {
    global().read().unwrap().clone()
}

pub fn with<T>(f: impl FnOnce(&mut Settings) -> T) -> T {
    let mut guard = global().write().unwrap();
    f(&mut guard)
}

/// Reads settings under a short-lived read lock (cheap, consistent snapshot).
pub fn with_read<T>(f: impl FnOnce(&Settings) -> T) -> T {
    let guard = global().read().unwrap();
    f(&guard)
}

// --- settings updates --------------------------------------------------------

/// Settings.parseAndUpdateSettings
pub fn parse_and_update_settings(settings: &[String]) -> bool {
    for s in settings {
        if let Some(eq) = s.find('=') {
            let (k, v) = s.split_at(eq);
            update_setting(&k.to_lowercase(), &v[1..].to_string());
        }
    }
    true
}

/// Settings.parseArgs
pub fn parse_args(args: &[String]) {
    for s in args {
        if let Some(rest) = s.strip_prefix("--") {
            match rest.find('=') {
                Some(eq) => {
                    let (k, v) = rest.split_at(eq);
                    update_setting(&k.to_lowercase(), &v[1..].to_string());
                }
                None => {
                    update_setting(&rest.to_lowercase(), "true");
                }
            }
        } else {
            crate::out::warning(&format!("Invalid command argument: {}", s));
        }
    }
}

/// The heart of the settings system: every key the server (or CLI args) may
/// set. Ported verbatim from Settings.updateSetting.
pub fn update_setting(setting: &str, value: &str) -> bool {
    let setting = setting.replace('-', "_");

    let result: Result<(), String> = (|| {
        with(|s| {
            match setting.as_str() {
                "min_client_build" => {
                    if value.parse::<i32>().unwrap_or(0) > CLIENT_BUILD {
                        crate::client::die_with_error("Your client is too old to connect to the Hentai@Home Network. Please download the new version of the client from http://hentaiathome.net/");
                    }
                }
                "cur_client_build" => {
                    if value.parse::<i32>().unwrap_or(0) > CLIENT_BUILD {
                        s.warn_new_client = true;
                    }
                }
                "server_time" => {
                    s.server_time_delta = value.parse::<i64>().unwrap_or(0) - now_unix();
                    crate::out::debug(&format!("Setting altered: serverTimeDelta={}", s.server_time_delta));
                    return; // handled: no debug re-log below
                }
                "rpc_server_port" => {
                    s.rpc_server_port = value.parse::<u16>().unwrap_or(80);
                }
                "rpc_server_ip" => {
                    let split: Vec<&str> = value.split(';').collect();
                    let mut servers = Vec::new();
                    let mut keep_current = false;
                    for addr in &split {
                        match parse_inet_address(addr) {
                            Ok(ip) => {
                                let host = ip.to_string().to_lowercase();
                                if let Some(cur) = &s.rpc_server_current {
                                    if cur == &host {
                                        keep_current = true;
                                    }
                                }
                                servers.push(ip);
                            }
                            Err(_) => return,
                        }
                    }
                    if keep_current {
                        crate::out::debug(&format!("Keeping current rpcServerCurrent={:?}", s.rpc_server_current));
                    } else {
                        s.rpc_server_current = None;
                    }
                    s.rpc_servers = servers;
                }
                "rpc_path" => {
                    s.rpc_path = value.to_string();
                }
                "host" => {
                    s.client_host = value.to_string();
                }
                "port" => {
                    if s.client_port == 0 {
                        s.client_port = value.parse::<u16>().unwrap_or(0);
                    }
                }
                "throttle_bytes" => {
                    // THIS SHOULD NOT BE ALTERED BY THE CLIENT AFTER STARTUP.
                    s.throttle_bytes = value.parse::<u64>().unwrap_or(0);
                }
                "disklimit_bytes" => {
                    let new_limit = value.parse::<u64>().unwrap_or(0);
                    if new_limit >= s.disk_limit_bytes {
                        s.disk_limit_bytes = new_limit;
                    } else {
                        crate::out::warning("The disk limit has been reduced. However, this change will not take effect until you restart your client.");
                    }
                }
                "diskremaining_bytes" => {
                    s.disk_remaining_bytes = value.parse::<u64>().unwrap_or(0);
                }
                "filesystem_blocksize" => {
                    s.filesystem_blocksize = value.parse::<u64>().unwrap_or(4096);
                    if s.filesystem_blocksize == 0 || s.filesystem_blocksize > 65536 {
                        crate::out::warning(&format!(
                            "A filesystem blocksize of {} bytes is not sane. Using the default of 4096 bytes.",
                            s.filesystem_blocksize
                        ));
                        s.filesystem_blocksize = 4096;
                    }
                }
                "rescan_cache" => {
                    s.rescan_cache = value == "true";
                }
                "verify_cache" => {
                    s.verify_cache = value == "true";
                    s.rescan_cache = value == "true";
                }
                "use_less_memory" => {
                    s.use_less_memory = value == "true";
                }
                "disable_logging" => {
                    s.disable_logs = value == "true";
                    // Java calls Out.disableLogging() unconditionally here,
                    // even when the value is "false" (a quirk in Settings.java)
                    crate::out::disable_logging();
                }
                "disable_bwm" => {
                    s.disable_bwm = value == "true";
                    s.disable_download_bwm = value == "true";
                }
                "disable_download_bwm" => {
                    s.disable_download_bwm = value == "true";
                }
                "disable_file_verification" => {
                    s.disable_file_verification = value == "true";
                }
                "disable_ip_origin_check" => {
                    s.disable_ip_origin_check = value == "true";
                }
                "disable_flood_control" => {
                    s.disable_flood_control = value == "true";
                }
                "skip_free_space_check" => {
                    s.skip_free_space_check = value == "true";
                }
                "max_connections" => {
                    s.override_conns = value.parse::<i32>().unwrap_or(0);
                }
                "max_allowed_filesize" => {
                    s.max_allowed_file_size = value.parse::<u64>().unwrap_or(1073741824);
                }
                "max_filename_length" => {
                    s.max_filename_length = value.parse::<usize>().unwrap_or(125);
                }
                "static_ranges" => {
                    // as of build 174, static ranges are only sent on startup
                    s.static_ranges = value
                        .split(';')
                        .filter(|r| r.len() == 4)
                        .map(|r| r.to_string())
                        .collect();
                    s.static_range_count = s.static_ranges.len() as i32;
                }
                "static_range_count" => {
                    // .. however, we still want to update the readout
                    s.static_range_count = value.parse::<i32>().unwrap_or(0);
                }
                "cache_dir" => {
                    s.cache_dir = value.to_string();
                }
                "temp_dir" => {
                    s.temp_dir = value.to_string();
                }
                "data_dir" => {
                    s.data_dir = value.to_string();
                }
                "log_dir" => {
                    s.log_dir = value.to_string();
                }
                "download_dir" => {
                    s.download_dir = value.to_string();
                }
                "image_proxy_type" => {
                    s.image_proxy_type = Some(value.to_lowercase());
                }
                "image_proxy_host" => {
                    s.image_proxy_host = Some(value.to_lowercase());
                }
                "image_proxy_port" => {
                    s.image_proxy_port = value.parse::<u16>().unwrap_or(0);
                }
                "flush_logs" => {
                    s.flush_logs = value == "true";
                }
                "silentstart" => {
                    // handled by the GUI in the original; nothing to do
                }
                _ => {
                    crate::out::warning(&format!("Unknown setting {} = {}", setting, value));
                    return;
                }
            }
        });

        Ok(())
    })();

    match result {
        Ok(()) => {
            crate::out::debug(&format!("Setting altered: {}={}", setting, value));
            true
        }
        Err(_) => {
            crate::out::warning(&format!("Failed parsing setting {} = {}", setting, value));
            false
        }
    }
}

/// Settings.initializeDirectories
pub fn initialize_directories() -> std::io::Result<()> {
    with(|s| {
        s.data_dir = tools_dir(&s.data_dir)?.to_string_lossy().into_owned();
        s.log_dir = tools_dir(&s.log_dir)?.to_string_lossy().into_owned();
        s.cache_dir = tools_dir(&s.cache_dir)?.to_string_lossy().into_owned();
        s.temp_dir = tools_dir(&s.temp_dir)?.to_string_lossy().into_owned();
        s.download_dir = tools_dir(&s.download_dir)?.to_string_lossy().into_owned();
        Ok(())
    })
}

fn tools_dir(p: &str) -> std::io::Result<PathBuf> {
    crate::out::debug(&format!("Using dir={}", p));
    crate::tools::check_and_create_dir(Path::new(p))
}

/// Settings.loadClientLoginFromFile
pub fn load_client_login_from_file() -> bool {
    let path = with_read(|s| s.data_dir().join(CLIENT_LOGIN_FILENAME));

    if !path.exists() {
        return false;
    }

    match crate::tools::get_string_file_contents(&path) {
        Ok(content) if !content.is_empty() => {
            let mut split = content.splitn(2, '-');
            let id = split.next().unwrap_or("");
            let key = split.next().unwrap_or("");
            if let Ok(id) = id.parse::<i64>() {
                with(|s| {
                    s.client_id = id;
                    s.client_key = key.to_string();
                });
                crate::out::info(&format!("Loaded login settings from {}", CLIENT_LOGIN_FILENAME));
                return true;
            }
            false
        }
        _ => false,
    }
}

/// Settings.promptForIDAndKey — writes the file on success; prompts come from input.rs
pub fn prompt_for_id_and_key() {
    // never wipe the saved login or spin on a non-interactive stdin (the
    // prompt would otherwise loop on EOF forever and destroy client_login)
    let interactive = unsafe { libc::isatty(0) == 1 };
    if !interactive {
        crate::client::die_with_error(
            "Authentication failed and no interactive console is available to prompt for new credentials.",
        );
        return;
    }

    crate::out::info("Before you can use this client, you will have to register it at https://e-hentai.org/hentaiathome.php");
    crate::out::info("IMPORTANT: YOU NEED A SEPARATE IDENT FOR EACH CLIENT YOU WANT TO RUN.");
    crate::out::info("DO NOT ENTER AN IDENT THAT WAS ASSIGNED FOR A DIFFERENT CLIENT UNLESS IT HAS BEEN RETIRED.");
    crate::out::info("After registering, enter your ID and Key below to start your client.");
    crate::out::info("(You will only have to do this once.)\n");

    with(|s| {
        s.client_id = 0;
        s.client_key = String::new();
    });

    loop {
        let id = crate::input::query_string("Enter Client ID").trim().to_string();
        match id.parse::<i64>() {
            Ok(n) if n >= 1000 => {
                with(|s| s.client_id = n);
                break;
            }
            _ => {
                crate::out::warning("Invalid Client ID. Please try again.");
            }
        }
    }

    loop {
        let key = crate::input::query_string("Enter Client Key").trim().to_string();
        with(|s| s.client_key = key.clone());
        if with_read(|s| s.login_credentials_are_syntax_valid()) {
            break;
        }
        crate::out::warning("Invalid Client Key, it must be exactly 20 alphanumerical characters. Please try again.");
    }

    let content = with_read(|s| format!("{}-{}", s.client_id, s.client_key));
    let path = with_read(|s| s.data_dir().join(CLIENT_LOGIN_FILENAME));
    if let Err(e) = crate::tools::put_string_file_contents(&path, &content) {
        crate::out::warning(&format!("Error encountered when writing {}: {}", CLIENT_LOGIN_FILENAME, e));
    }
}

pub static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
