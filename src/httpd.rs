//! HTTPServer.java + HTTPSession.java + HTTPResponse.java + the response
//! processors — the TLS server that serves cache files and takes servercmds.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use openssl::ssl::{SslAcceptor, SslMethod};
use sha1::Digest;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_openssl::SslStream;

pub struct ServerShared {
    pub sessions: AtomicUsize,
    pub allow_normal_connections: AtomicBool,
    pub cert_expiry: AtomicI64, // epoch ms
    pub bwm: Option<Arc<crate::bandwidth::HTTPBandwidthMonitor>>,
    pub flood_control: Mutex<HashMap<String, FloodControlEntry>>,
    pub client: Arc<crate::client::ClientState>,
}

impl ServerShared {
    pub fn new(client: Arc<crate::client::ClientState>) -> Arc<ServerShared> {
        let bwm = if crate::settings::with_read(|s| s.disable_bwm) {
            None
        } else {
            Some(Arc::new(crate::bandwidth::HTTPBandwidthMonitor::new()))
        };
        Arc::new(ServerShared {
            sessions: AtomicUsize::new(0),
            allow_normal_connections: AtomicBool::new(false),
            cert_expiry: AtomicI64::new(0),
            bwm,
            flood_control: Mutex::new(HashMap::new()),
            client,
        })
    }

    pub fn allow_normal_connections(&self) {
        self.allow_normal_connections.store(true, Ordering::SeqCst);
    }

    pub fn is_cert_expired(&self) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        self.cert_expiry.load(Ordering::SeqCst) < now + 86400000
    }

    pub fn prune_flood_control_table(&self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let mut table = self.flood_control.lock().unwrap();
        let stale: Vec<String> = table
            .iter()
            .filter(|(_, fce)| fce.last_connect < now - 60000)
            .map(|(k, _)| k.clone())
            .collect();
        for key in stale {
            table.remove(&key);
        }
    }
}

impl ServerShared {
    pub fn peer_ip_of(&self, ssl: &std::pin::Pin<Box<SslStream<TcpStream>>>) -> IpAddr {
        let tcp: &TcpStream = ssl.as_ref().get_ref().get_ref();
        tcp.peer_addr()
            .map(|a| a.ip())
            .unwrap_or_else(|_| "0.0.0.0".parse().unwrap())
    }
}

#[derive(Clone, Default)]
pub struct FloodControlEntry {
    connect_count: i64,
    last_connect: i64,
    blocktime: i64,
}

impl FloodControlEntry {
    fn is_blocked(&self) -> bool {
        let now = now_millis();
        self.blocktime > now
    }

    /// Returns false if this hit trips the flood control.
    fn hit(&mut self) -> bool {
        let now = now_millis();
        self.connect_count = (self.connect_count - (now - self.last_connect) / 1000).max(0) + 1;
        self.last_connect = now;

        if self.connect_count > 10 {
            // block this client from connecting for 60 seconds
            self.blocktime = now + 60000;
            false
        } else {
            true
        }
    }
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Java's localNetworkPattern: localhost/127./10./192.168./172.16-31./169.254./::1/fc/fd
pub fn is_local_network(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 127
                || o[0] == 10
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 169 && o[1] == 254)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            // ::1, 0:0:0:0:0:0:0:1
            if v6.is_loopback() {
                return true;
            }
            // fc|fd — IPv6 unique local addresses fc00::/7
            (seg[0] & 0xfe00) == 0xfc00
        }
    }
}

// --- certificate loading -----------------------------------------------------

pub struct CertData {
    pub acceptor: SslAcceptor,
    pub expiry_ms: i64,
}

// Legacy crypto (RC2-40-CBC p12 bags from the H@H server) needs OpenSSL's
// legacy provider; it must be loaded with an explicit module path and kept
// alive for the process lifetime.
static LEGACY_PROVIDERS: OnceLock<Vec<openssl::provider::Provider>> = OnceLock::new();

fn ensure_legacy_providers() {
    let _ = LEGACY_PROVIDERS.get_or_init(|| {
        let mut providers = Vec::new();
        // Provider::load uses the default libctx, whose module path comes from
        // config/OPENSSL_MODULES; point it at each possible distro location
        for path in ["/usr/lib/ossl-modules", "/usr/lib64/ossl-modules", "/usr/lib/x86_64-linux-gnu/ossl-modules"] {
            if !std::path::Path::new(path).is_dir() {
                continue;
            }
            std::env::set_var("OPENSSL_MODULES", path);
            if let Ok(legacy) = openssl::provider::Provider::load(None, "legacy") {
                providers.push(legacy);
                crate::out::debug(&format!("Loaded OpenSSL legacy provider from {}", path));
                break;
            }
        }
        providers
    });
}

/// Loads the server-issued PKCS#12 certificate (hathcert.p12, password = the
/// client key) and builds an SslAcceptor from it.
pub fn load_cert(cert_file: &PathBuf, pass: &str) -> Result<CertData, String> {
    let der = std::fs::read(cert_file).map_err(|e| format!("Could not read certificate file: {}", e))?;

    let parsed = match openssl::pkcs12::Pkcs12::from_der(&der).and_then(|p| p.parse2(pass)) {
        Ok(p) => p,
        Err(_) => {
            // OpenSSL 3+ refuses legacy PKCS#12 algorithms (RC2) by default
            ensure_legacy_providers();
            openssl::pkcs12::Pkcs12::from_der(&der)
                .and_then(|p| p.parse2(pass))
                .map_err(|e| format!("Could not parse certificate: {}", e))?
        }
    };

    let cert = parsed.cert.as_ref().ok_or("Certificate bag is empty")?;
    let expiry_ms = asn1_time_to_epoch_ms(cert.not_after());

    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())
        .map_err(|e| format!("Could not create SSL acceptor: {}", e))?;
    builder
        .set_certificate(cert)
        .map_err(|e| format!("Could not set certificate: {}", e))?;
    builder
        .set_private_key(parsed.pkey.as_ref().ok_or("Key bag is empty")?)
        .map_err(|e| format!("Could not set private key: {}", e))?;
    if let Some(cas) = parsed.ca {
        for ca in cas {
            let _ = builder.add_extra_chain_cert(ca);
        }
    }

    crate::out::debug(&format!(
        "Initialized SSL acceptor with cert {}",
        cert_file.display()
    ));

    Ok(CertData { acceptor: builder.build(), expiry_ms })
}

fn asn1_time_to_epoch_ms(t: &openssl::asn1::Asn1TimeRef) -> i64 {
    // the openssl crate version in use does not expose to_epoch(); parse the
    // display string instead ("MMM DD HH:mm:ss YYYY GMT")
    parse_asn1_display_time(&t.to_string())
}

fn parse_asn1_display_time(s: &str) -> i64 {
    // "Dec 08 12:34:56 2026 GMT" (note: openssl display has month first, no comma)
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() < 4 {
        return 0;
    }
    let month = MONTHS.iter().position(|m| m.eq_ignore_ascii_case(parts[0])).unwrap_or(0) as i64 + 1;
    let day: i64 = parts[1].parse().unwrap_or(1);
    let time: Vec<i64> = parts[2].split(':').filter_map(|x| x.parse().ok()).collect();
    let year: i64 = parts[3].trim_end_matches(".GMT").trim_end_matches("GMT").trim().parse().unwrap_or(1970);

    let (h, m, sec) = (
        time.first().copied().unwrap_or(0),
        time.get(1).copied().unwrap_or(0),
        time.get(2).copied().unwrap_or(0),
    );

    // days since epoch for y-m-d (civil algorithm inverse)
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;

    (days * 86400 + h * 3600 + m * 60 + sec) * 1000
}

// --- server lifecycle ----------------------------------------------------------

pub struct ServerHandle {
    stop_tx: tokio::sync::watch::Sender<bool>,
    join: tokio::task::JoinHandle<()>,
}

impl ServerHandle {
    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }

    pub fn is_finished(&self) -> bool {
        self.join.is_finished()
    }

    pub async fn wait_terminated(&mut self) {
        for _ in 0..300 {
            if self.join.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// HTTPServer.startConnectionListener + run — binds the port and spawns the
/// accept loop. Returns Err mirroring the Java startup failure text.
pub async fn start_connection_listener(
    port: u16,
    shared: Arc<ServerShared>,
) -> Result<ServerHandle, String> {
    let cert_file = crate::settings::with_read(|s| s.data_dir().join("hathcert.p12"));
    let pass = crate::settings::with_read(|s| s.client_key.clone());

    crate::out::info("Requesting certificate from server...");
    if !cert_file.exists() {
        let url = crate::rpc::get_server_connection_url(crate::rpc::ACT_GET_CERTIFICATE, "");
        match crate::downloader::download_to_file(&url, 10, 300, cert_file.clone(), false).await {
            Some(true) => {}
            _ => {
                crate::out::error(&format!("Could not retrieve certificate file {}", cert_file.display()));
                return Err("Could not retrieve certificate file".into());
            }
        }
    }

    let cert = match load_cert(&cert_file, &pass) {
        Ok(c) => c,
        Err(e) => {
            crate::out::error(&e);
            return Err(e);
        }
    };

    if cert.expiry_ms < now_millis() + 86400000 {
        crate::out::error("The retrieved certificate is expired, or the system time is off by more than a day. Correct the system time and try again.");
        return Err("Certificate expired".into());
    }
    shared.cert_expiry.store(cert.expiry_ms, Ordering::SeqCst);

    crate::out::info("Starting up the internal HTTP Server...");

    let listener = match TcpListener::bind(("0.0.0.0", port)).await {
        Ok(l) => l,
        Err(e) => {
            let msg = format!(
                "Could not start the internal HTTP server. This is most likely caused by something else running on port {}, which H@H is trying to use. In order to fix this, either shut down whatever else is using the port, or assign a different port to H@H.{}",
                port,
                if port < 1024 { format!(" It could also be caused by trying to use port {} on a system that disallows non-root users from binding to low ports.", port) } else { String::new() }
            );
            crate::out::error(&msg);
            crate::out::error(&format!("Bind error: {}", e));
            return Err(msg);
        }
    };

    crate::out::info(&format!(
        "Internal HTTP Server was successfully started, and is listening on port {}",
        port
    ));

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let acceptor = Arc::new(cert.acceptor);
    let stop_rx_task = stop_rx.clone();

    let join = tokio::spawn(async move {
        let mut conn_id = 0usize;
        let mut stop_rx_inner = stop_rx_task.clone();
        loop {
            tokio::select! {
                _ = stop_rx_inner.changed() => {
                    if *stop_rx_inner.borrow() {
                        crate::out::info("ServerSocket was closed and will no longer accept new connections.");
                        break;
                    }
                }
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, addr)) => {
                            conn_id += 1;
                            let shared = shared.clone();
                            let acceptor = acceptor.clone();

                            // gate check before spawning (HTTPServer.run)
                            let ip = addr.ip();
                            let host_address = ip.to_string().to_lowercase();
                            let client_host = crate::settings::with_read(|s| s.client_host.replace("::ffff:", ""));
                            let local_network_access = client_host == host_address || is_local_network(ip);
                            let api_server_access = crate::settings::with_read(|s| s.is_valid_rpc_server(ip));
                            let mut force_close = false;

                            if !api_server_access && !shared.allow_normal_connections.load(Ordering::SeqCst) {
                                crate::out::warning(&format!("Rejecting connection request from {} during startup.", host_address));
                                force_close = true;
                            } else if !api_server_access && !local_network_access {
                                let max_connections = crate::settings::with_read(|s| s.max_connections());
                                if shared.sessions.load(Ordering::SeqCst) as i32 > max_connections {
                                    crate::out::warning(&format!("Exceeded the maximum allowed number of incoming connections ({}).", max_connections));
                                    force_close = true;
                                } else {
                                    if shared.sessions.load(Ordering::SeqCst) as i32 > (max_connections as f64 * 0.8) as i32 {
                                        // let the dispatcher know that we're close to the breaking point
                                        tokio::spawn(async {
                                            crate::rpc::notify_overload().await;
                                        });
                                    }

                                    if !crate::settings::with_read(|s| s.disable_flood_control) {
                                        let mut table = shared.flood_control.lock().unwrap();
                                        let fce = table.entry(host_address.clone()).or_default();
                                        if !fce.is_blocked() {
                                            if !fce.hit() {
                                                crate::out::warning(&format!("Flood control activated for  {} (blocking for 60 seconds)", host_address));
                                                force_close = true;
                                            }
                                        } else {
                                            force_close = true;
                                        }
                                    }
                                }
                            }

                            if force_close {
                                drop(stream);
                            } else {
                                let cid = conn_id;
                                tokio::spawn(async move {
                                    handle_session(acceptor, stream, cid, local_network_access, shared).await;
                                });
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    Ok(ServerHandle { stop_tx, join })
}

// --- session handling -----------------------------------------------------------

/// HTTPSession.run
async fn handle_session(
    acceptor: Arc<SslAcceptor>,
    stream: TcpStream,
    conn_id: usize,
    local_network_access: bool,
    shared: Arc<ServerShared>,
) {
    let session_start = now_millis();
    shared.sessions.fetch_add(1, Ordering::SeqCst);
    crate::stats::set_open_connections(shared.sessions.load(Ordering::SeqCst) as isize);

    let info = format!("{{{:<17}}}", format!("{} }}", conn_id));

    // Phase 1: TLS + request read. Java's doTimeoutCheck kills any session
    // that has neither parsed a request nor sent a packet within 30 seconds.
    let (ssl_stream, peer_ip, request) = match tokio::time::timeout(Duration::from_secs(30), read_phase(&acceptor, stream, &shared)).await {
        Ok(r) => r,
        Err(_) => {
            shared.sessions.fetch_sub(1, Ordering::SeqCst);
            crate::stats::set_open_connections(shared.sessions.load(Ordering::SeqCst) as isize);
            return;
        }
    };

    let ssl_stream = match ssl_stream {
        Some(s) => s,
        None => {
            shared.sessions.fetch_sub(1, Ordering::SeqCst);
            crate::stats::set_open_connections(shared.sessions.load(Ordering::SeqCst) as isize);
            return;
        }
    };

    // Phase 2: parse + respond, capped like doTimeoutCheck does: 1800s for
    // servercmds, 180s for everything else (measured from session start).
    let hr = parse_request(request.as_deref(), local_network_access, conn_id, peer_ip, &shared).await;
    let cap_secs = if hr.is_servercmd { 1800 } else { 180 };
    let remaining = (session_start + cap_secs * 1000 - now_millis()).max(1) as u64;

    let result = tokio::time::timeout(Duration::from_secs(remaining), respond_phase(ssl_stream, hr, request, local_network_access, shared.clone(), info.clone())).await;

    shared.sessions.fetch_sub(1, Ordering::SeqCst);
    crate::stats::set_open_connections(shared.sessions.load(Ordering::SeqCst) as isize);

    if result.is_err() {
        crate::out::debug(&format!("{} Session exceeded the {}s cap and was closed.", info, cap_secs));
    }
}

/// TLS accept + request-line scan (the first half of HTTPSession.run).
async fn read_phase(
    acceptor: &Arc<SslAcceptor>,
    stream: TcpStream,
    shared: &Arc<ServerShared>,
) -> (
    Option<std::pin::Pin<Box<SslStream<TcpStream>>>>,
    IpAddr,
    Option<String>,
) {
    let mut ssl_stream = match tokio_select_tls(acceptor, stream).await {
        Ok(s) => s,
        Err(_) => return (None, "0.0.0.0".parse().unwrap(), None),
    };

    let peer_ip = shared.peer_ip_of(&ssl_stream);

    // read the request line the way HTTPSession.run does: scan lines until we
    // find a GET or HEAD, bail after 100 lines / 10000 bytes
    let (mut reader, _writer) = tokio::io::split(&mut ssl_stream);
    let mut buf_reader = BufReader::new(&mut reader);

    let mut request: Option<String> = None;
    let mut rcvd_bytes = 0usize;
    let mut read_lines = 0usize;
    let mut line_buf = Vec::new();

    loop {
        line_buf.clear();
        match tokio::time::timeout(Duration::from_secs(10), buf_reader.read_until(b'\n', &mut line_buf)).await {
            Ok(Ok(0)) => break, // EOF
            Ok(Ok(n)) => {
                rcvd_bytes += n;
                read_lines += 1;
                let line = String::from_utf8_lossy(&line_buf).trim_end_matches(['\r', '\n']).to_string();

                if is_get_or_head(&line) {
                    request = Some(line);
                } else if line.is_empty() {
                    // end of request header
                    break;
                }

                if !(read_lines < 100 && rcvd_bytes < 10000) {
                    break;
                }
            }
            Ok(Err(_)) | Err(_) => break, // timeout or error
        }
    }

    (Some(ssl_stream), peer_ip, request)
}

async fn respond_phase(
    mut ssl_stream: std::pin::Pin<Box<SslStream<TcpStream>>>,
    hr: HTTPResponse,
    request: Option<String>,
    local_network_access: bool,
    shared: Arc<ServerShared>,
    info: String,
) {

    let _is_servercmd = hr.is_servercmd;
    let request_head_only = hr.request_head_only;

    let (_reader, mut writer) = tokio::io::split(ssl_stream.as_mut());
    let mut status_code = hr.response_status_code;
    let mut processor = hr.processor;

    // getHTTPResponseProcessor: initialize file/proxy processors now; bare
    // error statuses get the Java fallback text processor
    if let Some(p) = processor.as_mut() {
        p.initialize().await;
        status_code = p.status_code();
    } else {
        let mut p = Processor::new_text(&format!("An error has occurred. ({})", status_code));
        if status_code == 405 {
            p.add_header_field("Allow", "GET,HEAD");
        }
        processor = Some(p);
    }

    let content_length = processor.as_ref().map(|p| p.content_length()).unwrap_or(0);
    let content_type = processor
        .as_ref()
        .map(|p| p.content_type())
        .unwrap_or_else(|| crate::settings::CONTENT_TYPE_DEFAULT.to_string());
    let extra_headers = processor.as_ref().map(|p| p.header_fields()).unwrap_or_default();

    // build the header
    let mut header = String::with_capacity(512);
    header.push_str(get_http_status_header(status_code));
    for (k, v) in &extra_headers {
        header.push_str(&format!("{}: {}\r\n", k, v));
    }
    header.push_str(&format!("Date: {}\r\n", httpdate::fmt_http_date(std::time::SystemTime::now())));
    header.push_str(&format!(
        "Server: Genetic Lifeform and Distributed Open Server {}\r\n",
        crate::settings::CLIENT_VERSION
    ));
    header.push_str("Connection: close\r\n");
    header.push_str(&format!("Content-Type: {}\r\n", content_type));
    if content_length > 0 {
        header.push_str("Cache-Control: public, max-age=31536000\r\n");
        header.push_str(&format!("Content-Length: {}\r\n", content_length));
    }
    header.push_str("\r\n");

    let header_bytes = header.as_bytes();

    let bwm = if local_network_access { None } else { shared.bwm.clone() };

    if let Some(bwm) = &bwm {
        bwm.wait_for_quota(header_bytes.len() as i64).await;
    }

    if writer.write_all(header_bytes).await.is_err() {
        finish(shared, processor, &info);
        return;
    }

    if !local_network_access {
        crate::stats::bytes_sent(header_bytes.len() as u64);
    }

    if request_head_only {
        let _ = writer.flush().await;
        crate::out::info(&format!(
            "{} Code={} {}",
            info,
            status_code,
            request.unwrap_or_else(|| "Invalid Request".to_string())
        ));
        finish(shared, processor, &info);
        return;
    }

    // stream the body
    let start_time = now_millis();
    if content_length > 0 {
        if let Some(mut p) = processor.take() {
            if request.is_some() {
                crate::out::info(&format!("{} Code={} Bytes={:<8} {}", info, status_code, content_length.to_string(), request.clone().unwrap()));
            }

            let mut written = 0i64;
            loop {
                if written >= content_length {
                    break;
                }
                match p.next_chunk().await {
                    Some(chunk) => {
                        if let Some(bwm) = &bwm {
                            bwm.wait_for_quota(chunk.len() as i64).await;
                        }
                        if writer.write_all(&chunk).await.is_err() {
                            // connection interrupted by remote host
                            break;
                        }
                        written += chunk.len() as i64;
                        if !local_network_access {
                            crate::stats::bytes_sent(chunk.len() as u64);
                        }
                    }
                    None => break,
                }
            }
            let _ = writer.flush().await;
            p.cleanup(written == content_length).await;

            let send_time = now_millis() - start_time;
            crate::out::info(&format!(
                "{} Finished processing request in {:.2} seconds{}",
                info,
                send_time as f64 / 1000.0,
                if send_time >= 10 { format!(" ({:.0} KB/s)", content_length as f64 / send_time as f64) } else { String::new() }
            ));
        }
    }

    finish(shared, processor, &info);
}

fn finish(shared: Arc<ServerShared>, processor: Option<Processor>, _info: &str) {
    if let Some(p) = processor {
        // late cleanup for header-only/error paths
        tokio::spawn(async move {
            p.cleanup(false).await;
        });
    }
    shared.sessions.fetch_sub(1, Ordering::SeqCst);
    crate::stats::set_open_connections(shared.sessions.load(Ordering::SeqCst) as isize);
}

async fn tokio_select_tls(
    acceptor: &SslAcceptor,
    stream: TcpStream,
) -> Result<std::pin::Pin<Box<SslStream<TcpStream>>>, openssl::ssl::Error> {
    let _ = stream.set_nodelay(true);
    let ssl = openssl::ssl::Ssl::new(acceptor.context())?;
    let mut ssl_stream = Box::pin(SslStream::new(ssl, stream)?);
    ssl_stream.as_mut().accept().await?;
    Ok(ssl_stream)
}

fn is_get_or_head(line: &str) -> bool {
    let upper: String = line.chars().take(5).collect::<String>().to_uppercase();
    upper.starts_with("GET") || upper.starts_with("HEAD")
}

fn get_http_status_header(statuscode: u16) -> &'static str {
    match statuscode {
        200 => "HTTP/1.1 200 OK\r\n",
        301 => "HTTP/1.1 301 Moved Permanently\r\n",
        400 => "HTTP/1.1 400 Bad Request\r\n",
        403 => "HTTP/1.1 403 Permission Denied\r\n",
        404 => "HTTP/1.1 404 Not Found\r\n",
        405 => "HTTP/1.1 405 Method Not Allowed\r\n",
        418 => "HTTP/1.1 418 I'm a teapot\r\n",
        501 => "HTTP/1.1 501 Not Implemented\r\n",
        502 => "HTTP/1.1 502 Bad Gateway\r\n",
        _ => "HTTP/1.1 500 Internal Server Error\r\n",
    }
}

// --- request parsing (HTTPResponse) ---------------------------------------------

pub struct HTTPResponse {
    pub response_status_code: u16,
    pub request_head_only: bool,
    pub is_servercmd: bool,
    pub processor: Option<Processor>,
}

impl Default for HTTPResponse {
    fn default() -> Self {
        HTTPResponse {
            response_status_code: 500, // if nothing alters this, there's a bug somewhere
            request_head_only: false,
            is_servercmd: false,
            processor: None,
        }
    }
}

async fn parse_request(
    request: Option<&str>,
    local_network_access: bool,
    conn_id: usize,
    peer_ip: IpAddr,
    shared: &Arc<ServerShared>,
) -> HTTPResponse {
    let _ = conn_id;
    let _ = local_network_access;
    let mut hr = HTTPResponse::default();

    let request = match request {
        Some(r) => r,
        None => {
            crate::out::debug("Client did not send a request.");
            hr.response_status_code = 400;
            return hr;
        }
    };

    let request_parts: Vec<&str> = request.trim().splitn(3, ' ').collect();
    if request_parts.len() != 3 {
        crate::out::debug("Invalid HTTP request form.");
        hr.response_status_code = 400;
        return hr;
    }

    if !(request_parts[0].eq_ignore_ascii_case("GET") || request_parts[0].eq_ignore_ascii_case("HEAD"))
        || !request_parts[2].starts_with("HTTP/")
    {
        crate::out::debug("HTTP request is not GET or HEAD.");
        hr.response_status_code = 405;
        return hr;
    }

    // The request URI may be an absolute path or an absolute URI
    let uri = strip_absolute_uri(request_parts[1]);
    let uri = uri.replace("%3d", "=");
    let urlparts: Vec<&str> = uri.split('/').collect();

    if urlparts.len() < 2 || !urlparts[0].is_empty() {
        crate::out::debug("The requested URL is invalid or not supported.");
        hr.response_status_code = 404;
        return hr;
    }

    hr.request_head_only = request_parts[0].eq_ignore_ascii_case("HEAD");

    if urlparts[1] == "h" {
        // form: /h/$fileid/$additional/$filename
        if urlparts.len() < 4 {
            hr.response_status_code = 400;
            return hr;
        }

        let fileid = urlparts[2];
        let additional = crate::tools::parse_additional(urlparts[3]);
        let mut keystamp_rejected = true;

        if let Some(keystamp) = additional.get("keystamp") {
            let parts: Vec<&str> = keystamp.split('-').collect();
            if parts.len() == 2 {
                if let Ok(keystamp_time) = parts[0].parse::<i64>() {
                    let server_time = crate::settings::with_read(|s| s.server_time());
                    if (server_time - keystamp_time).abs() < 900 {
                        let key = crate::settings::with_read(|s| s.client_key.clone());
                        let expected = &crate::tools::sha1_string(&format!("{}-{}-{}-hotlinkthis", keystamp_time, fileid, key))[..10];
                        if parts[1].eq_ignore_ascii_case(expected) {
                            keystamp_rejected = false;
                        }
                    }
                }
            }
        }

        let fileindex = additional.get("fileindex");
        let xres = additional.get("xres");

        if keystamp_rejected {
            hr.response_status_code = 403;
        } else {
            let hv = crate::hvfile::HVFile::from_fileid(fileid);
            let fileindex_ok = fileindex.map(|f| f.chars().all(|c| c.is_ascii_digit()) && !f.is_empty()).unwrap_or(false);
            let xres_ok = xres.map(|x| x == "org" || (x.chars().all(|c| c.is_ascii_digit()) && !x.is_empty())).unwrap_or(false);

            if hv.is_none() || fileindex.is_none() || xres.is_none() || !fileindex_ok || !xres_ok {
                crate::out::debug("Invalid or missing arguments.");
                hr.response_status_code = 404;
            } else {
                let hv = hv.unwrap();
                let requested_file = hv.get_local_file_path();

                let exists_ok = requested_file.is_file()
                    && std::fs::metadata(&requested_file).map(|m| m.len() == hv.get_size()).unwrap_or(false);

                if exists_ok {
                    // if this file has not been read for some time, and file
                    // verification is not on cooldown, verify the hash inline as
                    // the file is being sent
                    let (mark_new, cooldown) = shared.client.mark_recently_accessed(&hv);
                    let verify = mark_new
                        && !crate::settings::with_read(|s| s.disable_file_verification)
                        && !cooldown;
                    hr.processor = Some(Processor::new_file(hv.clone(), verify));
                    hr.response_status_code = 200;
                } else {
                    // non-existent file, or existing file has the wrong size. do
                    // an on-demand request of the file directly from the image servers
                    let fileindex = fileindex.unwrap().to_string();
                    let xres = xres.unwrap().to_string();
                    let sources = crate::rpc::get_static_range_fetch_urls(&fileindex, &xres, fileid).await;

                    match sources {
                        None => {
                            crate::out::debug(&format!("Sources was empty for fileindex={} xres={} fileid={}", fileindex, xres, fileid));
                            hr.response_status_code = 404;
                        }
                        Some(sources) => {
                            hr.processor = Some(Processor::new_proxy(fileid.to_string(), sources));
                            hr.response_status_code = 500;
                        }
                    }
                }
            }
        }

        return hr;
    } else if urlparts[1] == "servercmd" {
        // form: /servercmd/$command/$additional/$time/$key
        if !crate::settings::with_read(|s| s.is_valid_rpc_server(peer_ip)) {
            crate::out::debug("Got a servercmd from an unauthorized IP address");
            hr.response_status_code = 403;
            return hr;
        }

        if urlparts.len() < 6 {
            crate::out::debug("Got a malformed servercmd");
            hr.response_status_code = 403;
            return hr;
        }

        let command = urlparts[2];
        let additional = urlparts[3];
        let command_time: i64 = urlparts[4].parse().unwrap_or(0);
        let key = urlparts[5];

        let (cid, ckey) = crate::settings::with_read(|s| (s.client_id, s.client_key.clone()));
        let server_time = crate::settings::with_read(|s| s.server_time());

        if (command_time - server_time).abs() > crate::settings::MAX_KEY_TIME_DRIFT
            || crate::tools::sha1_string(&format!("hentai@home-servercmd-{}-{}-{}-{}-{}", command, additional, cid, command_time, ckey)) != key
        {
            crate::out::debug("Got a servercmd with expired or incorrect key");
            hr.response_status_code = 403;
            return hr;
        }

        hr.response_status_code = 200;
        hr.is_servercmd = true;
        hr.processor = Some(process_remote_api_command(command, additional).await);
        return hr;
    } else if urlparts[1] == "t" {
        // form: /t/$testsize/$testtime/$testkey
        if urlparts.len() < 5 {
            hr.response_status_code = 400;
            return hr;
        }

        // send a randomly generated file of a given length for speed testing purposes
        let testsize: i64 = urlparts[2].parse().unwrap_or(0);
        let testtime: i64 = urlparts[3].parse().unwrap_or(0);
        let testkey = urlparts[4];

        let server_time = crate::settings::with_read(|s| s.server_time());
        if (testtime - server_time).abs() > crate::settings::MAX_KEY_TIME_DRIFT {
            crate::out::debug("Got a speedtest request with expired key");
            hr.response_status_code = 403;
            return hr;
        }

        let (cid, ckey) = crate::settings::with_read(|s| (s.client_id, s.client_key.clone()));
        if crate::tools::sha1_string(&format!("hentai@home-speedtest-{}-{}-{}-{}", testsize, testtime, cid, ckey)) != testkey {
            crate::out::debug("Got a speedtest request with invalid key");
            hr.response_status_code = 403;
            return hr;
        }

        crate::out::debug(&format!("Sending threaded proxy test with testsize={} testtime={} testkey={}", testsize, testtime, testkey));

        hr.response_status_code = 200;
        hr.processor = Some(Processor::new_speedtest(testsize.max(0) as u64));
        crate::stats::set_program_status("Running speed tests...");
        return hr;
    } else if urlparts.len() == 2 {
        if urlparts[1] == "favicon.ico" {
            // Redirect to the main website icon
            hr.processor = Some(Processor::new_text(""));
            hr.processor.as_mut().unwrap().add_header_field("Location", "https://e-hentai.org/favicon.ico");
            hr.response_status_code = 301;
            return hr;
        } else if urlparts[1] == "robots.txt" {
            hr.processor = Some(Processor::new_text_with_type("User-agent: *\nDisallow: /", "text/plain"));
            hr.response_status_code = 200;
            return hr;
        }
    }

    crate::out::debug(&format!("Invalid request type '{}'", urlparts[1]));
    hr.response_status_code = 404;
    hr
}

fn strip_absolute_uri(uri: &str) -> String {
    // strip "^http://[^/]+/" case-insensitively
    let lower = uri.to_lowercase();
    if let Some(rest) = lower.strip_prefix("http://") {
        if let Some(slash) = rest.find('/') {
            return rest[slash..].to_string();
        }
    }
    uri.to_string()
}

// --- remote API commands ---------------------------------------------------------

async fn process_remote_api_command(command: &str, additional: &str) -> Processor {
    let add_table = crate::tools::parse_additional(additional);

    if command.eq_ignore_ascii_case("still_alive") {
        Processor::new_text("I feel FANTASTIC and I'm still alive")
    } else if command.eq_ignore_ascii_case("threaded_proxy_test") {
        process_threaded_proxy_test(&add_table).await
    } else if command.eq_ignore_ascii_case("speed_test") {
        let testsize = add_table.get("testsize").and_then(|v| v.parse().ok()).unwrap_or(1000000u64);
        crate::stats::set_program_status("Running speed tests...");
        Processor::new_speedtest(testsize)
    } else if command.eq_ignore_ascii_case("refresh_settings") {
        crate::rpc::refresh_server_settings().await;
        Processor::new_text("")
    } else if command.eq_ignore_ascii_case("start_downloader") {
        crate::client::start_downloader_global();
        Processor::new_text("")
    } else if command.eq_ignore_ascii_case("refresh_certs") {
        crate::client::set_cert_refresh_global();
        Processor::new_text("")
    } else {
        Processor::new_text("INVALID_COMMAND")
    }
}

async fn process_threaded_proxy_test(add_table: &HashMap<String, String>) -> Processor {
    let hostname = add_table.get("hostname").cloned().unwrap_or_default();
    let protocol = add_table.get("protocol").cloned();
    let port: u16 = add_table.get("port").and_then(|v| v.parse().ok()).unwrap_or(0);
    let testsize: u64 = add_table.get("testsize").and_then(|v| v.parse().ok()).unwrap_or(0);
    let testcount: usize = add_table.get("testcount").and_then(|v| v.parse().ok()).unwrap_or(0);
    let testtime: u64 = add_table.get("testtime").and_then(|v| v.parse().ok()).unwrap_or(0);
    let testkey = add_table.get("testkey").cloned().unwrap_or_default();

    crate::out::debug(&format!(
        "Running speedtest against hostname={} protocol={:?} port={} testsize={} testcount={} testtime={} testkey={}",
        hostname, protocol, port, testsize, testcount, testtime, testkey
    ));

    let mut handles = Vec::new();

    for _ in 0..testcount {
        let hostname = hostname.clone();
        let protocol = protocol.clone();
        let testkey = testkey.clone();
        handles.push(tokio::task::spawn_blocking(move || {
            let rnd = crate::settings::rand_int();
            let proto = protocol.as_deref().unwrap_or("http");
            let url = format!(
                "{}://{}:{}/t/{}/{}/{}/{}",
                proto, hostname, port, testsize, testtime, testkey, rnd
            );
            let mut dl = crate::downloader::FileDownloader::new_discard(&url, 10, 60);
            let ok = dl.download_file();
            (ok && dl.get_content_length() >= testsize as i64, dl.get_download_time_millis())
        }));
    }

    let mut successful_tests = 0;
    let mut total_time_millis: i64 = 0;

    for h in handles {
        if let Ok((ok, ms)) = h.await {
            if ok {
                successful_tests += 1;
                total_time_millis += ms;
            }
        }
    }

    crate::out::debug(&format!(
        "Ran speedtest against hostname={} testsize={} testcount={}, reporting successfulTests={} totalTimeMillis={}",
        hostname, testsize, testcount, successful_tests, total_time_millis
    ));

    Processor::new_text(&format!("OK:{}-{}", successful_tests, total_time_millis))
}

// --- processors --------------------------------------------------------------------

/// The response body source; mirrors HTTPResponseProcessor + subclasses.
pub enum Processor {
    Text {
        data: Vec<u8>,
        content_type: String,
        status_code: u16,
        header_fields: Vec<(String, String)>,
    },
    File {
        hv: crate::hvfile::HVFile,
        path: PathBuf,
        verify: bool,
        remaining: u64,
        offset: u64,
        file: Option<tokio::fs::File>,
        hasher: Option<sha1::Sha1>,
        content_type: String,
        status_code: u16,
        header_fields: Vec<(String, String)>,
    },
    Speedtest {
        random: Vec<u8>,
        remaining: u64,
        content_type: String,
        status_code: u16,
        header_fields: Vec<(String, String)>,
    },
    Proxy {
        state: Option<crate::proxy::ProxyState>,
        content_type: String,
        status_code: u16,
        header_fields: Vec<(String, String)>,
    },
}

impl Processor {
    pub fn new_text(text: &str) -> Processor {
        Processor::new_text_with_type(text, crate::settings::CONTENT_TYPE_DEFAULT)
    }

    pub fn new_text_with_type(text: &str, content_type: &str) -> Processor {
        Processor::Text {
            data: text.as_bytes().to_vec(),
            content_type: content_type.to_string(),
            status_code: 200,
            header_fields: Vec::new(),
        }
    }

    /// HTTPResponseProcessorFile constructor; initialize() opens the file.
    pub fn new_file(hv: crate::hvfile::HVFile, verify: bool) -> Processor {
        Processor::File {
            hv,
            path: PathBuf::new(),
            verify,
            remaining: 0,
            offset: 0,
            file: None,
            hasher: None,
            content_type: String::new(),
            status_code: 500,
            header_fields: Vec::new(),
        }
    }

    pub fn new_speedtest(testsize: u64) -> Processor {
        let mut random = vec![0u8; 8192];
        // fill with pseudo-random bytes from our xorshift RNG
        let mut state = crate::settings::rand_u32() as u64 | 1;
        for chunk in random.chunks_mut(8) {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let v = state.wrapping_mul(0x2545F4914F6CDD1D);
            let n = chunk.len();
            chunk.copy_from_slice(&v.to_le_bytes()[..n]);
        }
        Processor::Speedtest {
            random,
            remaining: testsize,
            content_type: "application/octet-stream".to_string(),
            status_code: 200,
            header_fields: Vec::new(),
        }
    }

    pub fn new_proxy(fileid: String, sources: Vec<String>) -> Processor {
        Processor::Proxy {
            state: Some(crate::proxy::ProxyState::new(fileid, sources)),
            content_type: String::new(),
            status_code: 500,
            header_fields: Vec::new(),
        }
    }

    pub fn content_type(&self) -> String {
        match self {
            Processor::Text { content_type, .. } => content_type.clone(),
            Processor::File { content_type, .. } => content_type.clone(),
            Processor::Speedtest { content_type, .. } => content_type.clone(),
            Processor::Proxy { content_type, .. } => content_type.clone(),
        }
    }

    pub fn content_length(&self) -> i64 {
        match self {
            Processor::Text { data, .. } => data.len() as i64,
            Processor::File { remaining, .. } => *remaining as i64,
            Processor::Speedtest { remaining, .. } => *remaining as i64,
            Processor::Proxy { state, .. } => state.as_ref().map(|s| s.content_length()).unwrap_or(0),
        }
    }

    pub fn status_code(&self) -> u16 {
        match self {
            Processor::Text { status_code, .. } => *status_code,
            Processor::File { status_code, .. } => *status_code,
            Processor::Speedtest { status_code, .. } => *status_code,
            Processor::Proxy { status_code, .. } => *status_code,
        }
    }

    pub fn header_fields(&self) -> Vec<(String, String)> {
        match self {
            Processor::Text { header_fields, .. } => header_fields.clone(),
            Processor::File { header_fields, .. } => header_fields.clone(),
            Processor::Speedtest { header_fields, .. } => header_fields.clone(),
            Processor::Proxy { header_fields, .. } => header_fields.clone(),
        }
    }

    /// HTTPResponseProcessor.initialize + getPreparedTCPBuffer setup.
    pub async fn initialize(&mut self) {
        match self {
            Processor::Text { .. } => {}
            Processor::File { hv, path, remaining, file, hasher, content_type, status_code, verify, .. } => {
                *path = hv.get_local_file_path();
                match tokio::fs::File::open(&*path).await {
                    Ok(f) => {
                        *remaining = hv.get_size();
                        if *verify {
                            *hasher = Some(sha1::Sha1::new());
                        }
                        *content_type = hv.get_mime_type().to_string();
                        *status_code = 200;
                        crate::stats::file_sent();
                        *file = Some(f);
                    }
                    Err(_) => {
                        crate::out::warning(&format!("Failed reading content from {}", path.display()));
                        *status_code = 500;
                        *remaining = 0;
                    }
                }
            }
            Processor::Speedtest { .. } => {}
            Processor::Proxy { state, content_type, status_code, .. } => {
                if let Some(s) = state.as_mut() {
                    match s.initialize().await {
                        Ok((len, ct)) => {
                            *status_code = 200;
                            *content_type = ct;
                            s.content_length_override = len as i64;
                        }
                        Err(code) => {
                            *status_code = code;
                        }
                    }
                } else {
                    *status_code = 500;
                }
            }
        }
    }

    /// Adds a custom header field (HTTPResponseProcessor.addHeaderField).
    pub fn add_header_field(&mut self, k: &str, v: &str) {
        match self {
            Processor::Text { header_fields, .. } => header_fields.push((k.to_string(), v.to_string())),
            Processor::File { header_fields, .. } => header_fields.push((k.to_string(), v.to_string())),
            Processor::Speedtest { header_fields, .. } => header_fields.push((k.to_string(), v.to_string())),
            Processor::Proxy { header_fields, .. } => header_fields.push((k.to_string(), v.to_string())),
        }
    }

    /// Returns the next chunk of body data, or None when done.
    pub async fn next_chunk(&mut self) -> Option<Vec<u8>> {
        const CHUNK: usize = 16384;
        match self {
            Processor::Text { data, .. } => {
                if data.is_empty() {
                    None
                } else {
                    Some(std::mem::take(data))
                }
            }
            Processor::File { file, remaining, offset, hasher, .. } => {
                if *remaining == 0 {
                    return None;
                }
                let f = file.as_mut()?;
                let len = CHUNK.min(*remaining as usize);
                let mut buf = vec![0u8; len];
                let n = f.read(&mut buf).await.ok()?;
                if n == 0 {
                    return None;
                }
                *remaining -= n as u64;
                *offset += n as u64;
                if let Some(h) = hasher {
                    use sha1::Digest;
                    h.update(&buf[..n]);
                }
                buf.truncate(n);
                Some(buf)
            }
            Processor::Speedtest { random, remaining, .. } => {
                if *remaining == 0 {
                    return None;
                }
                let len = (CHUNK as u64).min(*remaining) as usize;
                let start = (crate::settings::rand_u32() as usize) % (random.len().saturating_sub(len).max(1));
                let end = (start + len).min(random.len());
                let mut out = Vec::with_capacity(len);
                if end - start < len {
                    out.extend_from_slice(&random[start..end]);
                    out.extend_from_slice(&random[..len - (end - start)]);
                } else {
                    out.extend_from_slice(&random[start..end]);
                }
                *remaining -= len as u64;
                Some(out)
            }
            Processor::Proxy { state, .. } => {
                let s = state.as_mut()?;
                s.next_chunk().await
            }
        }
    }

    /// HTTPResponseProcessor.cleanup
    pub async fn cleanup(self, completed: bool) {
        match self {
            Processor::File { hv, path, hasher, remaining, .. } => {
                // if the remote client closed the connection before the file was
                // fully read, parts of the preimage are missing; skip the check
                if let Some(h) = hasher {
                    use sha1::Digest;
                    if remaining == 0 && completed {
                        let sha1_hash = crate::tools::hex_encode(&h.finalize());
                        if hv.get_hash() == sha1_hash {
                            crate::out::debug(&format!("Checked integrity of file {}, found expected digest={}", hv.get_fileid(), sha1_hash));
                        } else {
                            crate::out::warning(&format!(
                                "Checked integrity of file {}, found mismatching digest={}; corrupt file will be deleted from the cache",
                                hv.get_fileid(),
                                sha1_hash
                            ));
                            let _ = std::fs::remove_file(&path);
                            let mut cache = crate::client::global_cache();
                            cache.delete_file_from_cache(&hv);
                        }
                    }
                }
            }
            Processor::Proxy { state, .. } => {
                if let Some(s) = state {
                    s.proxy_thread_completed().await;
                }
            }
            _ => {}
        }
    }
}
