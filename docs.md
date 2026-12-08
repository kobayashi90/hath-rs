# hath-rs — Architecture & Rewrite Documentation

This document describes *how* the Rust rewrite works and *why* it is shaped
the way it is: the source mapping from the original Java client, the protocol
as implemented, the on-disk formats, the concurrency and shutdown design, every
deliberate deviation from the original, the defects that live testing exposed,
and how the verification was carried out.

Companion document: [README.md](README.md) (build and usage).

---

## 1. Goals and constraints

1. **Behavioural parity.** The server must not be able to tell the difference:
   same RPC calls, same hash chains, same HTTP semantics, same log lines, same
   shutdown ritual. Where the original had a quirk, the quirk is reproduced
   unless it is outright broken (see §9).
2. **No JVM.** One static-ish binary, no JRE, no `ObjectInputStream`, no RMI.
3. **Small dependency surface.** Async runtime + TLS + HTTP client + hashing.
   Everything else is hand-ported from the Java.
4. **Crash safety.** A kill at the wrong moment must degrade to a cache rescan,
   never to corrupted state.

The original: 38 Java files, 7,738 lines. The port: 15 Rust files, ~6,200
lines. The reduction comes from the JVM scaffolding (serialization, threads as
first-class objects, the GUI) disappearing, not from dropped behaviour.

---

## 2. Source mapping

| Rust module | Lines | Java counterpart | Responsibility |
|---|---:|---|---|
| `main.rs` | 38 | `HentaiAtHomeClient` (main) | entry point, arg plumbing |
| `client.rs` | 658 | `HentaiAtHomeClient`, `CachePruner` | startup, master loop, shutdown |
| `rpc.rs` | 511 | `ServerHandler`, `ServerResponse`, `CakeSphere` | all server RPC |
| `settings.rs` | 663 | `Settings`, parts of `Tools` | settings table, args, dirs, login file |
| `httpd.rs` | 1287 | `HTTPServer`, `HTTPSession`, `HTTPResponse`, `HTTPResponseProcessor*` | TLS server and everything it serves |
| `cache.rs` | 871 | `CacheHandler` | cache index, LRU, persistence, static ranges |
| `hvfile.rs` | 162 | `HVFile` | fileid/keytime integrity parsing |
| `downloader.rs` | 348 | `FileDownloader` | single-file fetches with size/time limits |
| `gallery.rs` | 680 | `GalleryDownloader` | whole-gallery downloads |
| `proxy.rs` | 387 | `ProxySupport` | SOCKS/HTTP proxy for downloads |
| `bandwidth.rs` | 108 | `BandwidthLimiter` | token-bucket throttling of served bytes |
| `stats.rs` | 171 | `Stats` | counters, program status, byte history |
| `out.rs` | 149 | `Out` | console + `log_out`/`log_err` loggers |
| `tools.rs` | 143 | `Tools` | SHA-1 helpers, file utilities, RNG |
| `input.rs` | 16 | `Input` | interactive credential prompts |

Naming follows the original class names so that any line of Java can be found
in the Rust by searching for the class it came from; each module opens with a
comment naming its source files.

---

## 3. Startup sequence

`run()` in `client.rs` mirrors `HentaiAtHomeClient.run()` step for step:

1. Build `ClientState` **first** so `die_with_error` works during early startup
   (the Java code registers the active client before `parseArgs` too).
2. `parse_args` → `initialize_directories` (creates missing dirs) → start
   loggers.
3. Banner lines (version, build, warranty text) — identical wording.
4. Load `data/client_login`; if absent or malformed, prompt interactively
   (§8.4).
5. **`server_stat`** — gets server time, minimum client build; also establishes
   the time delta used to correct `acttime` on every later request.
6. **`client_login`** — authenticates, returns the full settings block
   (static ranges, host, port, throttle, disk limit, feature switches).
7. Cache handler construction: persistent-index attempt → else full scan (§6).
8. Install signal handlers (SIGINT/SIGTERM).
9. Start the HTTPS listener on the assigned port. Failures here are fatal
   (`Failed to initialize HTTPServer`).
10. `allow_normal_connections()` — until this point, non-RPC connections are
    rejected with *"Rejecting connection request during startup."*
11. **`client_start`** — the external connectivity test. On
    `FAIL_CONNECT_TEST` the client prints the port-forwarding guidance and
    **stays alive** in diagnostic mode (matching Java, which returns from
    `run()` but is held open by its non-daemon accept thread). Ctrl+C then
    shuts down without notifying the server, since it never registered as
    started.
12. Enter the master loop.

Each early-exit checkpoint calls `finish_shutdown()` (§8), so the cache index
is always persisted on the way out.

---

## 4. Master loop

A 1-second tick loop (Java's `run()` thread). Work is dispatched on
`thread_skip_counter`:

| Every | Action |
|---|---|
| tick | cycle the LRU table, shift byte-rate history |
| 1 s | run the maintenance pass in `spawn_blocking` (see below) |
| every 6th (`% 6 == 2`) | prune the flood-control table |
| every 11th | send `still_alive` RPC |
| every 30th | warn if server-time delta > 24 h; renew the certificate if expired (fatal if renewal cannot proceed) |
| every 1440th | clear the marked-failed RPC host |
| every 2160th | fetch the 12-hour blacklist |
| on demand | certificate refresh: `notify_suspend` → wait for the listener to drain → restart it → `notify_resume` |

Suspension (`suspended_until`) gates the whole tick, so a suspended client does
nothing but sleep — Java's `suspendMasterThread` semantics.

The maintenance pass is deliberately `spawn_blocking`: cache sizing and disk
probing are syscall-heavy and must not stall the async runtime. Its tick
counters are **threaded through** the task (returned at the end of each pass)
rather than captured — see §10.2.

---

## 5. Protocol details

### 5.1 RPC (server-bound)

Plain HTTP to `http://<rpc-host><rpc-path>?…`, with a rotating list of hosts
supplied by the server.

```
actkey = sha1("hentai@home-<act>-<add>-<cid>-<acttime>-<key>")
?clientbuild=181&act=<act>&add=<add>&cid=<cid>&acttime=<corrected-time>&actkey=<actkey>
```

* `acttime` is the server's time, not the local clock — taken from the delta
  established by `server_stat`, which is what makes a wrong local clock
  harmless.
* RPC hosts arrive IPv6-mapped (`::ffff:a.b.c.d`); they are normalised to
  plain IPv4 before use, exactly as the JVM does, because the HTTP client
  rejects the mapped form.

Responses are signed:

```
OK-<time>-<sha1("<time>-<clientkey>\n<line2>\n<line3>…")>
```

The hash covers every line after the header; a mismatch yields
`RESPONSE_HASH_FAILED`. `FAIL-*` responses carry a code and a host;
`KEY_EXPIRED` triggers a `server_stat` refresh and one retry.

Actions implemented: `server_stat`, `client_settings`, `client_login`,
`client_start`, `client_stop`, `still_alive`, `get_blacklist`, `get_cert`,
`dlfetch`, `dlfails`, `srfetch`, `overload`, `client_suspend`,
`client_resume`.

### 5.2 HTTPS serving (client-bound)

Session lifecycle (Java's `HTTPSession.run`, split into two phases so each has
its own deadline):

1. **Read phase — 30 s cap.** TLS handshake (server cert from `hathcert.p12`),
   then scan for a `GET`/`HEAD` request line: up to 100 lines / 10,000 bytes.
   No request within 30 s ⇒ connection dropped.
2. **Parse + respond — cap of 180 s** (1,800 s for `servercmd`), measured from
   session start. Anything still running when the cap expires is closed, which
   is how Java's `doTimeoutCheck` reaps slow clients.

Routes:

| Route | Behaviour |
|---|---|
| `/h/<fileid>/keystamp=<t>-<k>;fileindex=…;xres=…` | serve a cached image (GET or HEAD) |
| `/servercmd/<cmd>/<add>/<time>/<key>` | authenticated server command |
| `/t/<size>/<time>/<key>` | speed test: `<size>` bytes of PRNG output |
| `/robots.txt` | `User-agent: * / Disallow: /` |
| `/favicon.ico` | 301 to the site icon |
| anything else | 404; non-GET/HEAD ⇒ 400 |

**Keystamp authentication** (per request):

```
keytime, key = split(keystamp, '-', 2)
|keytime - server_time| <= MAX_KEY_TIME_DRIFT     else 403 (expired)
key == sha1("<keytime>-<fileid>-<clientkey>-hotlinkthis")[0..10]   else 403
```

A cached file that fails its own size/shape check is re-verified against the
server before being handed out (with a verification cooldown so a poisoned
entry cannot spin the CPU).

**Server commands** — same auth shape with a different seed string:

```
key == sha1("hentai@home-servercmd-<cmd>-<add>-<cid>-<time>-<clientkey>")
```

| Command | Effect |
|---|---|
| `still_alive` | *"I feel FANTASTIC and I'm still alive"* |
| `threaded_proxy_test` | N concurrent downloads against a target host |
| `speed_test` | speed-test processor with `testsize` (default 1 000 000) |
| `refresh_settings` | re-fetch settings over RPC, reply empty |
| `start_downloader` | start the gallery downloader |
| `refresh_certs` | schedule certificate renewal |
| anything else | `INVALID_COMMAND` |

Speed-test keys use `sha1("hentai@home-speedtest-<size>-<time>-<cid>-<key>")`.

**Error responses** fall back to Java's generic body,
`An error has occurred. (<code>)`, with `Allow: GET,HEAD` on 405.

Every response carries `Server: Genetic Lifeform and Distributed Open Server
1.6.6` — the original banner, because parity means parity.

### 5.3 Flood control and bandwidth

Per-IP request tracking with periodic pruning; served bytes pass through a
token-bucket limiter (`wait_for_quota`) so the configured throttle is honoured
mid-transfer rather than after it. Byte counters are only advanced for
non-local connections, as in the original.

---

## 6. Cache subsystem

### 6.1 On-disk layout

```
cache/02/09/0209b1dadc8de39e1a7c432543bc4af3d15d171e-1759486-jpg
        └─┴─┘ └────────────────────────────────────────┘ └───────┘ └─┴─┘
         shard  sha1 part of the fileid                  size      type
```

`fileid = <4 hex static-range><40 hex hash>-<size>-<type>`; the shard directory
is the first four hex characters. Filenames are kept byte-for-byte as the
server dictates.

### 6.2 Persistent index (a deliberate format change)

The Java client serialises `pcache` objects with `ObjectOutputStream`. Those
blobs are opaque to anything but a JVM — a rewrite cannot read them, and
sharing them with a running Java client would be a corruption hazard. The Rust
client therefore uses an open format, with cross-checks so a torn write can
only ever cost a rescan:

| File | Content |
|---|---|
| `pcache_lru` | exactly `LRU_CACHE_SIZE` (1,048,576) little-endian `u16` entries — 2,097,152 bytes |
| `pcache_ages` | JSON object `{ "<static-range>": <oldest-access unix ms>, … }` |
| `pcache_info` | `cacheCount=`, `cacheSize=`, `lruClearPointer=`, `agesHash=`, `lruHash=` |

`agesHash`/`lruHash` are SHA-1 hex over the **raw bytes** of the corresponding
file.

Load algorithm:

1. Missing `pcache_info` ⇒ rescan.
2. Parse all five fields; **delete `pcache_info` immediately** so any later
   failure leaves no half-trusted index behind.
3. Fewer than five fields ⇒ rescan.
4. Verify both hashes; mismatch ⇒ rescan (this is the path that caught the
   shutdown race in §10.3).
5. Validate the LRU file length (`2 × LRU_CACHE_SIZE`); wrong length ⇒ rescan.
6. Success ⇒ `fast_startup`: skip the disk scan entirely.

Save (only when `cache_loaded`): write `pcache_ages`, hash it, write
`pcache_lru`, hash it, write `pcache_info` **last**. A crash mid-save therefore
leaves either a stale-but-consistent index (rejected by the hash check) or no
index — never a plausible-looking wrong one. `delete_persistent_data()` runs
unconditionally after every load attempt, exactly as Java does, so the index is
regenerated from live state at each shutdown.

Old/JVM-format files fail the hash check on sight and force one rescan — a
clean migration path rather than a compatibility burden.

### 6.3 Runtime

`CacheHandler` owns the LRU table (a `Vec<u16>` of 1 M entries, cycled each
tick), per-range oldest-access ages, size accounting (apparent vs. estimated on
disk), free-space policy, blacklist application, and the over-limit pruning
that keeps the cache inside `disklimit_bytes`. Recent-access marking and
verification cooldowns live behind the same mutex so serving and pruning cannot
disagree about a file's state.

---

## 7. Downloads

* **`downloader.rs`** — single-file fetch with hard limits (size, time), used
  for static-range material and proxy tests. Reports failures back over RPC
  (`dlfails`).
* **`gallery.rs`** — walks a gallery's file list, fetches metadata, then
  downloads entries sequentially with progress logging; stops on shutdown or
  when the server reports no more work.
* **`proxy.rs`** — SOCKS4/4a/5 and HTTP CONNECT support so downloads can be
  routed through a proxy (`ureq`'s SOCKS feature); the client's own serving
  path never uses it.
* **`bandwidth.rs`** — the shared token bucket used by the serving path.

---

## 8. Concurrency, errors and shutdown

### 8.1 Model

Single `tokio` multi-thread runtime. Long-lived tasks: master loop, pruner,
signal handler, HTTP accept loop, and one task per connection. Blocking work
(cache scan, disk probing, file hashing) goes through `spawn_blocking` so it
cannot stall the reactor.

Shared state is plain `Mutex`/`RwLock` around small structs (settings, cache,
server handle) plus atomics for flags. The original's `Hashtable`/`volatile`
discipline maps directly. Locks are never held across an `.await`.

### 8.2 `die_with_error` does not exit

Java's `dieWithError` calls `shutdown()` synchronously, and the JVM dies when
the last non-daemon thread ends. Rust has no such luck: exiting the process
from inside a random task would skip the cache save. So `die_with_error()`
**flags** shutdown, records the message in `DIE_ERROR`, and returns; the
control flow unwinds to the nearest checkpoint, which calls
`finish_shutdown()` → `shutdown()` → save → `exit`.

The corollary — every fatal path must *reach* a checkpoint — is a real design
obligation, and one early version of the login loop violated it (§10.1).

### 8.3 Idempotent shutdown

`shutdown()` is guarded by a `SHUTDOWN_STARTED` flag. The first caller owns
the sequence: flush logs → notify the server (only if startup completed) →
drain the HTTP server (unless fast) → farewell → persist cache → exit.

Later callers **wait** rather than exit. Java's guard is `if (!shutdown) { … }`
— a second call is simply a no-op. Exiting instead (the obvious Rust
translation) turns any two-shutdown race into a `process::exit` that kills the
first caller mid-save; that exact bug was observed in the wild (§10.3).

### 8.4 Credential prompting

If `client_login` is missing, the client prompts — but only when stdin is a
TTY. On a dead stdin the original would spin on EOF forever while also having
zeroed the credentials; this port refuses, logs a fatal error, and shuts down
without touching the saved file.

---

## 9. Deliberate differences from the Java client

| Area | Java | hath-rs |
|---|---|---|
| Cache index format | Java `ObjectOutputStream` blobs | open format: raw LRU array + JSON ages + SHA-1 cross-checks (§6.2) |
| Fatal errors | `dieWithError` → `shutdown()` inline | flag + unwind to a checkpoint, so the cache always saves (§8.2) |
| Second `shutdown()` call | no-op | waits for the first (§8.3) |
| GUI / `ClientAPI` | windowed UI, `clientSuspend`/`resume`/`refreshSettings` hooks | console only; the hooks are in-process in the original and have no network surface |
| Interactive prompts | `System.console()` | TTY-gated, never clobber saved credentials (§8.4) |
| HTTP client | `HttpURLConnection` | `ureq` (with SOCKS support for downloads) |
| TLS | JSSE + `KeyStore` | `openssl`/`tokio-openssl`; legacy provider loaded for the RC2-40-CBC certificate bag |
| Serialization | `ObjectInputStream` etc. | not needed anywhere |
| Threads | raw `Thread` + `join` loops | tokio tasks; blocking work in `spawn_blocking` |

Reproduced *on purpose*, quirks included: the unconditional
`Out.disableLogging()` call during settings parse (Java calls it even when the
value is `false`), the `An error has occurred. (NNN)` error body, the
`Genetic Lifeform and Distributed Open Server` banner, and the farewell/cat-art
ritual on shutdown.

---

## 10. Defects found during live testing

Everything below was found by running the port against the production server,
not by reading code. All are fixed.

### 10.1 Runaway login loop (severity: high — abusive to the server)

`die_with_error()` only flags shutdown, but the `load_client_settings_from_server`
retry loop had no checkpoint after its fatal branches. A fatal server response
(`FAIL_STARTUP_LOOP`, unsupported location, CID in use…) therefore fell
straight back into another `client_login`: **~32 requests per second**, which
the server correctly interpreted as a startup loop and banned for 15 minutes.

Fix: the loop checks the shutdown flag at the top and immediately after a
failed `server_stat`; the interactive prompt is TTY-gated (§8.4).

### 10.2 Cache pruner counters never accumulated (severity: medium)

The pruner's tick counters lived *outside* a `move` closure and were copied
fresh into the blocking task every second. `cache_check_ticks += 1` therefore
always ran on a freshly-copied `0`, the `> check_frequency` test could never
pass, and the periodic cache check never fired — only the over-limit path
worked, which a healthy cache never triggers.

Fix: counters are passed into the task and returned at the end of each pass.

### 10.3 Double-shutdown race corrupted the cache index (severity: high)

Two code paths wait for Ctrl+C in diagnostic mode (the `FAIL_CONNECT_TEST`
branch and the signal handler). Both reached `shutdown()`; the second saw
`SHUTDOWN_STARTED` and called `process::exit(0)` — killing the first **between
writing `pcache_ages` and writing `pcache_lru`/`pcache_info`**. The next start
then failed the hash check and rescanned. Reproduced deterministically with
`kill -INT`.

Fix: second caller waits (§8.3). Verified with a save → `sha1sum` → reload
round trip.

### 10.4 Bogus `client_stop` after startup failure (severity: low)

`die_with_error()` set `report_shutdown`, so a fatal error *before*
`client_start` still sent `client_stop` on the way out — the server answers
`FAIL_NOT_LOGGED_IN`. Java only sets `reportShutdown` after a successful start.

### 10.5 `disable_logging` stored but never applied (severity: low)

The server sends `disable_logging=true`; Java calls `Out.disableLogging()`
immediately while parsing, the port only stored the flag and kept writing log
files. Now applied during parse, quirk included.

### 10.6 Credential prompt destroyed `client_login` (severity: high, latent)

On any authentication failure the prompt ran unconditionally: it zeroed the
saved credentials *before* asking for input, then looped forever on EOF when
stdin was not a TTY — destroying the login file and spinning. Only reachable
when credentials are rejected, which is exactly when you cannot afford it.

### 10.7 HTTP error responses had no body (severity: low)

Bare error statuses (400/403/404/405) were sent without the fallback text
processor, so clients got an empty body instead of
`An error has occurred. (403)`.

---

## 11. Verification methodology

**Sandbox.** `testrun/` holds an isolated data/log/cache tree (all of it
git-ignored) so experiments never touch a real installation.

**Seeded cache.** Six synthetic image files were placed in two static ranges
assigned to the test client, giving a cache that is non-empty without
depending on live traffic (an empty cache with many static ranges is a fatal
condition, by design).

**Test matrix (all against production):**

| Test | Method | Result |
|---|---|---|
| Handshake | `server_stat` → `client_login` | settings applied, 150 static ranges |
| TLS | `curl -k` against the listening port | server cert loaded, handshake OK |
| File GET | full URL with valid keystamp | 200, `cmp` byte-identical |
| File HEAD | same URL, `-I` | 200, headers correct |
| Bad keystamp | wrong signature | 403 + error body |
| Expired keystamp | `keytime=1000` | 403 + error body |
| Unknown path | `/nonexistent` | 404 |
| Wrong method | `POST /robots.txt` | 400 |
| `robots.txt` | GET | correct body |
| `servercmd` | signed `still_alive`, `refresh_settings` | correct responses |
| Speed test | `/t/25000/…` | 200, exactly 25 000 bytes |
| Persistence | shutdown → `sha1sum` vs `pcache_info` → restart | hashes match, `Successfully loaded persistent cache data` |
| Shutdown | `SIGINT` | farewell, metadata saved, clean exit |
| External reachability | TCP probe from a separate VPS | port closed ⇒ confirmed router port-forwarding, not a client fault |

**Negative-path testing mattered more than the happy path** — six of the seven
defects in §10 only appear on failure branches (rejected login, killed
shutdown, dead stdin, disabled logging).

---

## 12. Known gaps and future work

* **Downloader, gallery downloader, proxy and bandwidth limiter** are ported
  and compile clean, but were never exercised with real traffic: the test
  client never received downloads because its port was not reachable from the
  internet. They need a run behind a working port-forward (or a local
  fetch harness) before being called verified.
* **`threaded_proxy_test`** is implemented but has not been driven by a real
  server command.
* **No GUI** and no `ClientAPI` hooks (deliberate; §9).
* **No CI.** `cargo test` covers hashing, URL parsing and fileid parsing only;
  the protocol surface deserves property tests around the hash chains.
* **Flood control and connection limits** have no load test behind them.

---

## 13. License

GPL-3.0, as a derivative work of the original HentaiAtHome client. See
[LICENSE](LICENSE).
