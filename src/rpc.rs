//! ServerHandler.java + ServerResponse.java + CakeSphere.java — all
//! communication with the H@H main server.
//!
//! Protocol notes preserved from the original:
//!   - RPC goes over plain HTTP (CLIENT_RPC_PROTOCOL is "http://")
//!   - Every request carries an actkey: sha1("hentai@home-<act>-<add>-<cid>-<acttime>-<key>")
//!   - Responses are signed: "OK-<time>-<hash>" where
//!     hash = sha1("<time>-<clientkey>\n<line2>\n<line3>...")

use std::sync::atomic::{AtomicBool, Ordering};

pub static LOGIN_VALIDATED: AtomicBool = AtomicBool::new(false);

pub const ACT_SERVER_STAT: &str = "server_stat";
pub const ACT_GET_BLACKLIST: &str = "get_blacklist";
pub const ACT_GET_CERTIFICATE: &str = "get_cert";
pub const ACT_CLIENT_LOGIN: &str = "client_login";
pub const ACT_CLIENT_SETTINGS: &str = "client_settings";
pub const ACT_CLIENT_START: &str = "client_start";
pub const ACT_CLIENT_SUSPEND: &str = "client_suspend";
pub const ACT_CLIENT_RESUME: &str = "client_resume";
pub const ACT_CLIENT_STOP: &str = "client_stop";
pub const ACT_STILL_ALIVE: &str = "still_alive";
pub const ACT_STATIC_RANGE_FETCH: &str = "srfetch";
pub const ACT_DOWNLOADER_FETCH: &str = "dlfetch";
pub const ACT_DOWNLOADER_FAILREPORT: &str = "dlfails";
pub const ACT_OVERLOAD: &str = "overload";

/// ServerHandler.getURLQueryString
pub fn get_url_query_string(act: &str, add: &str) -> String {
    let corrected_time = crate::settings::with_read(|s| s.server_time());
    let (cid, key) = crate::settings::with_read(|s| (s.client_id, s.client_key.clone()));
    let actkey = crate::tools::sha1_string(&format!(
        "hentai@home-{}-{}-{}-{}-{}",
        act, add, cid, corrected_time, key
    ));

    format!(
        "clientbuild={}&act={}&add={}&cid={}&acttime={}&actkey={}",
        crate::settings::CLIENT_BUILD, act, add, cid, corrected_time, actkey
    )
}

/// ServerHandler.getServerConnectionURL
pub fn get_server_connection_url(act: &str, add: &str) -> String {
    let host = crate::settings::with(|s| s.get_rpc_server_host());
    let path = crate::settings::with_read(|s| s.rpc_path.clone());
    format!(
        "{}{}/{}{}",
        crate::settings::CLIENT_RPC_PROTOCOL,
        host,
        path,
        get_url_query_string(act, add)
    )
}

#[derive(Debug, Clone)]
pub enum ServerResponse {
    /// RESPONSE_STATUS_OK, response text lines
    Ok(Vec<String>),
    /// RESPONSE_STATUS_FAIL
    Fail { code: String, host: String },
    /// RESPONSE_STATUS_NULL (no usable response)
    Null { code: String, host: String },
}

impl ServerResponse {
    pub fn is_ok(&self) -> bool {
        matches!(self, ServerResponse::Ok(_))
    }

    pub fn response_text(&self) -> Option<&Vec<String>> {
        match self {
            ServerResponse::Ok(t) => Some(t),
            _ => None,
        }
    }

    pub fn fail_code(&self) -> &str {
        match self {
            ServerResponse::Fail { code, .. } => code,
            ServerResponse::Null { code, .. } => code,
            _ => "",
        }
    }

    pub fn fail_host(&self) -> &str {
        match self {
            ServerResponse::Fail { host, .. } => host,
            ServerResponse::Null { host, .. } => host,
            _ => "",
        }
    }
}

/// ServerResponse.getServerResponse — fetches and validates a server response.
/// `retryact` matches the Java KEY_EXPIRED retry behavior.
async fn get_server_response(url: String, retryact: Option<&str>) -> ServerResponse {
    let response = match crate::downloader::fetch_as_string(&url, 3600).await {
        Some(s) => s,
        None => {
            return ServerResponse::Null {
                code: "NO_RESPONSE".into(),
                host: host_of(&url),
            }
        }
    };

    crate::out::debug(&format!("Received response: {}", response));
    let split: Vec<&str> = response.split('\n').collect();

    if split.is_empty() {
        return ServerResponse::Null {
            code: "NO_RESPONSE".into(),
            host: host_of(&url),
        };
    }

    let first = split[0];

    if first.starts_with("TEMPORARILY_UNAVAILABLE") {
        return ServerResponse::Null {
            code: "TEMPORARILY_UNAVAILABLE".into(),
            host: host_of(&url),
        };
    }

    if first.starts_with("OK-") {
        let validated_header: Vec<&str> = first.split('-').collect();

        if validated_header.len() < 3 {
            return ServerResponse::Fail {
                code: "RESPONSE_HASH_FAILED".into(),
                host: host_of(&url),
            };
        }

        // we don't actually check the responseTime, it's just a vary
        let response_time = validated_header[1];
        let expected_response_hash = validated_header[2];

        // the hash in the first line validates the rest of the response, if any
        let mut checked_response = format!("{}-{}", response_time, crate::settings::with_read(|s| s.client_key.clone()));

        for line in &split[1..] {
            checked_response.push('\n');
            checked_response.push_str(line);
        }

        let checked_hash = crate::tools::sha1_string(&checked_response);

        if checked_hash == expected_response_hash {
            return ServerResponse::Ok(split[1..].iter().map(|s| s.to_string()).collect());
        }

        crate::out::warning("Received an invalid response hash from the server");
        return ServerResponse::Fail {
            code: "RESPONSE_HASH_FAILED".into(),
            host: host_of(&url),
        };
    }

    if first == "KEY_EXPIRED" && retryact.is_some() {
        crate::out::warning("Server reported expired key; attempting to refresh time from server and retrying");
        Box::pin(refresh_server_stat()).await;
        let retry_url = get_server_connection_url(retryact.unwrap(), "");
        return Box::pin(get_server_response(retry_url, None)).await;
    }

    ServerResponse::Fail {
        code: first.to_string(),
        host: host_of(&url),
    }
}

fn host_of(url: &str) -> String {
    // URL is "http://<host>[:<port>]/..."
    let rest = url.strip_prefix("http://").unwrap_or(url);
    let end = rest.find('/').unwrap_or(rest.len());
    let hostport = &rest[..end];
    match hostport.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => hostport.to_string(),
    }
}

async fn server_response(act: &str) -> ServerResponse {
    let url = get_server_connection_url(act, "");
    get_server_response(url, Some(act)).await
}

async fn handle_response_status(sr: &ServerResponse) {
    if !sr.is_ok() {
        crate::settings::with(|s| s.mark_rpc_server_failure(sr.fail_host()));
    }
}

// --- simple notifications ----------------------------------------------------

async fn simple_notification(act: &str, human_readable: &str) -> bool {
    let sr = server_response(act).await;
    handle_response_status(&sr).await;

    if sr.is_ok() {
        crate::out::debug(&format!("{} notification successful.", human_readable));
        true
    } else {
        crate::out::warning(&format!("{} notification failed.", human_readable));
        false
    }
}

pub async fn notify_suspend() -> bool {
    simple_notification(ACT_CLIENT_SUSPEND, "Suspend").await
}

pub async fn notify_resume() -> bool {
    simple_notification(ACT_CLIENT_RESUME, "Resume").await
}

pub async fn notify_shutdown() -> bool {
    simple_notification(ACT_CLIENT_STOP, "Shutdown").await
}

/// Notify the dispatcher that we are close to the connection limit; rate
/// limited to one notification per 30 seconds like the original.
pub async fn notify_overload() -> bool {
    static LAST_OVERLOAD_NOTIFICATION: std::sync::Mutex<i64> = std::sync::Mutex::new(0);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    let may_notify = {
        let mut last = LAST_OVERLOAD_NOTIFICATION.lock().unwrap();
        if *last < now - 30000 {
            *last = now;
            true
        } else {
            false
        }
    };
    if may_notify {
        return simple_notification(ACT_OVERLOAD, "Overload").await;
    }
    false
}

// --- complex notifications ----------------------------------------------------

pub async fn notify_start() -> bool {
    let sr = server_response(ACT_CLIENT_START).await;
    handle_response_status(&sr).await;

    if sr.is_ok() {
        crate::out::info("Start notification successful. There may be a short wait before the server registers this client on the network.");
        crate::stats::server_contact();
        return true;
    }

    let failcode = sr.fail_code().to_string();

    crate::out::warning(&format!("Startup Failure: {}", failcode));

    if failcode.starts_with("FAIL_CONNECT_TEST") {
        crate::out::info("");
        crate::out::info("************************************************************************************************************************************");
        crate::out::info("The client has failed the external connectivity test.");
        crate::out::info(&format!("The server could not connect to the client, which usually means it is not publicly reachable from the internet."));
        crate::out::info(&format!("If you are behind a NAT and/or firewall, check that port {} is open and forwarded to this computer.", crate::settings::with_read(|s| s.client_port)));
        crate::out::info("If you need assistance with forwarding a port to this client, locate a guide for your particular router at https://portforward.com/");
        crate::out::info(&format!("You may also want to check that {} matches your public IPv4 address.", crate::settings::with_read(|s| s.client_host.replace("::ffff:", ""))));
        crate::out::info("Your outgoing and incoming IP address must be the same; the address above is your current outgoing IP as seen by the server.");
        crate::out::info("If your setup is using a non-transparent proxy, you may be able to fix this by starting the client with --disable-ip-origin-check");
        crate::out::info("This is mostly applicable if you are seeing 'Rejecting connection request during startup' errors referencing a local network IP.");
        crate::out::info("The client will remain running so you can diagnose firewall and port forwarding issues.");
        crate::out::info("Hit Ctrl+C in console mode to exit the program.");
        crate::out::info("************************************************************************************************************************************");
        crate::out::info("");

        return false;
    } else if failcode.starts_with("FAIL_OTHER_CLIENT_CONNECTED") {
        crate::out::info("");
        crate::out::info("************************************************************************************************************************************");
        crate::out::info("The server detected that another client was already connected from this computer or local network.");
        crate::out::info("You can only have one client running per public IPv4 address.");
        crate::out::info("The program will now terminate.");
        crate::out::info("************************************************************************************************************************************");
        crate::out::info("");

        crate::client::die_with_error("FAIL_OTHER_CLIENT_CONNECTED");
    } else if failcode.starts_with("FAIL_CID_IN_USE") {
        crate::out::info("");
        crate::out::info("************************************************************************************************************************************");
        crate::out::info("The server detected that another client is already using this Client ID.");
        crate::out::info("If the client was not shut down properly and your IP changed, you may have to wait up to 24 hours for the old session to time out.");
        crate::out::info("If you want to run more than one client, you have to apply for additional Client IDs.");
        crate::out::info("The program will now terminate.");
        crate::out::info("************************************************************************************************************************************");
        crate::out::info("");

        crate::client::die_with_error("FAIL_CID_IN_USE");
    }

    false
}

/// ServerHandler.loadClientSettingsFromServer — registers the client, applies
/// server-side settings, and loops prompting for credentials on auth failure.
pub async fn load_client_settings_from_server() {
    crate::stats::set_program_status("Loading settings from server...");
    let cid = crate::settings::with_read(|s| s.client_id);
    crate::out::info(&format!(
        "Connecting to the Hentai@Home Server to register client with ID {}...",
        cid
    ));

    let mut failed_initial = false;

    loop {
        // die_with_error() only flags a shutdown for the graceful path; a
        // fatal startup failure must not fall back into another login attempt
        if crate::settings::SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
            return;
        }

        if !refresh_server_stat().await {
            if crate::settings::SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
                return;
            }
            if failed_initial {
                crate::client::die_with_error("Failed to get initial stats from server.");
            } else {
                failed_initial = true;
                crate::out::warning("\nAuthentication failed; please re-enter your Client ID and Key");
                crate::settings::prompt_for_id_and_key();
                continue;
            }
        }

        crate::out::info("Reading Hentai@Home client settings from server...");
        let sr = server_response(ACT_CLIENT_LOGIN).await;

        if sr.is_ok() {
            LOGIN_VALIDATED.store(true, Ordering::SeqCst);
            crate::out::info("Applying settings...");
            crate::settings::parse_and_update_settings(sr.response_text().unwrap());
            crate::out::info("Finished applying settings");
            break;
        } else if matches!(sr, ServerResponse::Null { .. }) {
            crate::client::die_with_error("Failed to get a login response from server.");
        } else if sr.fail_code().starts_with("FAIL_STARTUP_LOOP") {
            crate::out::info("");
            crate::out::info("************************************************************************************************************************************");
            crate::out::info("The server detected that the client is stuck in a startup loop, and has blocked it for 15 minutes.");
            crate::out::info("Fix whatever is preventing the client from starting, and try again in a bit.");
            crate::out::info("The program will now terminate.");
            crate::out::info("************************************************************************************************************************************");
            crate::out::info("");

            crate::client::die_with_error("The client has failed too many recent startup attempts; wait 15 minutes and try again.");
        } else if sr.fail_code().starts_with("FAIL_UNSUPPORTED_LOCATION") {
            crate::out::info("");
            crate::out::info("************************************************************************************************************************************");
            crate::out::info("The server detected that the client is located in a country that H@H does not support.");
            crate::out::info(&sr.fail_code().to_string());
            crate::out::info("The program will now terminate.");
            crate::out::info("************************************************************************************************************************************");
            crate::out::info("");

            crate::client::die_with_error("The client appears to be located in a country that H@H does not support.");
        } else {
            crate::out::warning(&format!(
                "\nAuthentication failed; please re-enter your Client ID and Key (Code: {})",
                sr.fail_code()
            ));
            crate::settings::prompt_for_id_and_key();
        }
    }
}

pub async fn refresh_server_settings() -> bool {
    crate::out::info("Refreshing Hentai@Home client settings from server...");
    let sr = server_response(ACT_CLIENT_SETTINGS).await;
    handle_response_status(&sr).await;

    if sr.is_ok() {
        crate::settings::parse_and_update_settings(sr.response_text().unwrap());
        crate::out::info("Finished applying settings");
        true
    } else {
        crate::out::warning("Failed to refresh settings");
        false
    }
}

pub async fn refresh_server_stat() -> bool {
    crate::stats::set_program_status("Getting initial stats from server...");
    // get timestamp and minimum client build from server
    let sr = server_response(ACT_SERVER_STAT).await;
    handle_response_status(&sr).await;

    if sr.is_ok() {
        crate::settings::parse_and_update_settings(sr.response_text().unwrap());
        true
    } else {
        false
    }
}

pub async fn get_blacklist(deltatime: u64) -> Option<Vec<String>> {
    let url = get_server_connection_url(ACT_GET_BLACKLIST, &deltatime.to_string());
    let sr = get_server_response(url, None).await;
    handle_response_status(&sr).await;

    if sr.is_ok() {
        return sr.response_text().cloned();
    }
    None
}

/// CakeSphere.stillAlive — fired off asynchronously like the Java thread.
pub fn still_alive_test(resume: bool) {
    tokio::spawn(async move {
        let act = if resume {
            get_server_connection_url(ACT_STILL_ALIVE, "resume")
        } else {
            get_server_connection_url(ACT_STILL_ALIVE, "")
        };

        let sr = get_server_response(act, None).await;

        if sr.is_ok() {
            crate::out::debug("Successfully performed a stillAlive test for the server.");
            crate::stats::server_contact();
        } else if matches!(sr, ServerResponse::Null { .. }) {
            crate::settings::with(|s| s.mark_rpc_server_failure(sr.fail_host()));
            crate::out::warning("Failed to connect to the server for the stillAlive test. This is probably a temporary connection problem.");
        } else if sr.fail_code().starts_with("TERM_BAD_NETWORK") {
            crate::client::die_with_error("Client is shutting down since the network is misconfigured; correct firewall/forwarding settings then restart the client.");
        } else {
            crate::out::debug(&format!("Failed to perform stillAlive test: {}", sr.fail_code()));
        }
    });
}

pub async fn get_static_range_fetch_urls(fileindex: &str, xres: &str, fileid: &str) -> Option<Vec<String>> {
    let url = get_server_connection_url(
        ACT_STATIC_RANGE_FETCH,
        &format!("{};{};{}", fileindex, xres, fileid),
    );
    let sr = get_server_response(url, None).await;
    handle_response_status(&sr).await;

    if sr.is_ok() {
        let urls: Vec<String> = sr
            .response_text()
            .unwrap()
            .iter()
            .filter(|s| !s.is_empty())
            .cloned()
            .collect();
        if !urls.is_empty() {
            return Some(urls);
        }
    }

    crate::out::info(&format!("Failed to request static range download link for {}.", fileid));
    None
}

pub async fn get_downloader_fetch_url(gid: i64, page: i64, fileindex: &str, xres: &str, fileretry: i32) -> Option<String> {
    let url = get_server_connection_url(
        ACT_DOWNLOADER_FETCH,
        &format!("{};{};{};{};{}", gid, page, fileindex, xres, fileretry),
    );
    let sr = get_server_response(url, None).await;
    handle_response_status(&sr).await;

    if sr.is_ok() {
        if let Some(first) = sr.response_text().unwrap().first() {
            if !first.is_empty() {
                return Some(first.clone());
            }
        }
    }

    crate::out::info(&format!("Failed to request gallery file url for fileindex={}.", fileindex));
    None
}

pub async fn report_downloader_failures(failures: &[String]) {
    let failcount = failures.len();

    if failcount < 1 || failcount > 50 {
        // if we're getting a lot of distinct failures, it's probably a problem with this client
        return;
    }

    let s = failures.join(";");
    let url = get_server_connection_url(ACT_DOWNLOADER_FAILREPORT, &s);
    let sr = get_server_response(url, None).await;
    handle_response_status(&sr).await;

    crate::out::debug(&format!(
        "Reported {} download failures with response {}",
        failcount,
        if sr.is_ok() { "OK" } else { "FAIL" }
    ));
}
