# hath-rs

**A ground-up Rust rewrite of the HentaiAtHome 1.6.6 client (client build 181).**

HentaiAtHome is the distributed caching client for the E-Hentai.org image
network: it receives an assignment of static file ranges from the server,
caches those images on disk, and serves them back to gallery visitors over
HTTPS. This project is a from-scratch reimplementation of that client in Rust,
ported from the original GPL-licensed Java sources — same wire protocol, same
file-serving semantics, same log output, no JVM.

> **Unofficial.** Not affiliated with, endorsed by, or connected to the
> E-Hentai.org administrators. It talks to the real H@H server using the same
> public protocol as the official client. Running it uses your own Client ID
> and is subject to the same rules as the official client.

---

## Status

Feature-complete for console operation and **verified end-to-end against the
live H@H server** — login, settings, TLS serving, keystamp authentication,
server commands, speed tests, cache persistence and graceful shutdown were all
exercised against production. See [Verification](#verification) for the exact
test matrix.

| Area | Status |
|---|---|
| Server RPC (`server_stat`, `client_login`, `client_stop`, settings, still-alive, blacklist) | done |
| HTTPS file serving with keystamp auth | done |
| `servercmd` handlers (`still_alive`, `threaded_proxy_test`, `speed_test`, `refresh_settings`, `start_downloader`, `refresh_certs`) | done |
| Cache handler, LRU table, persistent cache, static ranges | done |
| File downloader, gallery downloader, SOCKS/HTTP proxy, bandwidth limiter | done |
| Stats, logging, flood control, cert renewal | done |
| Graceful shutdown / signal handling | done |
| Graphical interface, `ClientAPI` hooks (GUI-only in the original) | not ported — console only |

Dependencies are deliberately small: `tokio`, `openssl`/`tokio-openssl`,
`ureq` (SOCKS-capable), `sha1`, `serde_json`, `httpdate`, `libc`.

---

## Building

Requires a Rust toolchain (edition 2021) and OpenSSL development headers.

```sh
cargo build --release     # → target/release/hath-rs
cargo test                # unit tests
```

The release binary is a single self-contained executable (~4 MB).

**OpenSSL note.** The certificate the server issues to each client
(`hathcert.p12`) is encrypted with legacy PKCS#12 algorithms (RC2-40-CBC for
the cert bag, 3DES for the key bag). OpenSSL 3+ refuses these unless the
`legacy` provider is loaded, so the client loads it on demand from
`/usr/lib/ossl-modules` (also probed: `/usr/lib64/ossl-modules`,
`/usr/lib/x86_64-linux-gnu/ossl-modules`). Nothing to configure — it just
works on any distro that ships `legacy.so`.

---

## Usage

```sh
hath-rs \
  --data-dir=./data \
  --log-dir=./log \
  --cache-dir=./cache \
  --temp-dir=./tmp \
  --download-dir=./download
```

### First run

If `data/client_login` does not exist, the client prompts on an interactive
terminal for your Client ID and Client Key (register a client at
<https://e-hentai.org/hentaiathome.php>) and writes them to that file. When
stdin is *not* a TTY (systemd, `nohup`, cron) it refuses to prompt rather than
clobber the saved credentials, and exits with a clear error instead.

### Command-line arguments

Every argument is `--key=value` (or `--flag` for booleans); hyphens and
underscores are interchangeable. They map onto the same settings table the
server uses, so anything the server can set, the command line can set too.

| Argument | Meaning |
|---|---|
| `--data-dir=PATH` | credentials, certificate, persistent cache state |
| `--log-dir=PATH` | `log_out` / `log_err` files |
| `--cache-dir=PATH` | the image cache itself (this is the big one) |
| `--temp-dir=PATH` | in-flight downloads |
| `--download-dir=PATH` | gallery downloads |
| `--disable-ip-origin-check` | skip the "your incoming and outgoing IP must match" check — useful behind NAT or for offline testing |
| `--rescan-cache` / `--verify-cache` | ignore/rebuild the persistent cache index |
| `--skip-free-space-check` | don't abort when the disk can't hold the configured cache size |
| `--disable-logging`, `--disable-bwm`, `--disable-flood-control`, `--disable-file-verification`, `--use-less-memory` | same-named behaviour switches as the official client |
| `--port=N`, `--max-connections=N`, `--throttle-bytes=N`, `--disklimit-bytes=N`, `--static-ranges=a;b;c` | numeric/string settings |

Missing directories are created on startup.

### Files the client manages

| File | Purpose |
|---|---|
| `data/client_login` | `ClientID-ClientKey` — **keep private, never commit** |
| `data/hathcert.p12` | server-issued TLS certificate (password = your Client Key) |
| `data/pcache_lru` | 1 MiB raw LRU index (u16 entries, little-endian) |
| `data/pcache_ages` | JSON map of static-range → oldest-access timestamp |
| `data/pcache_info` | metadata + SHA-1 cross-checks of the two files above |
| `log/log_out`, `log/log_err` | rotating log files (server can disable these) |
| `cache/XX/YY/<fileid>-<size>-<type>` | cached images, sharded by the first 4 hex chars of the fileid |

### Shutting down

`SIGINT` (Ctrl+C) or `SIGTERM` triggers a graceful shutdown: the server is
notified (only if startup completed), open requests drain for up to 30 seconds,
cache metadata is written, and a farewell is printed — the same ritual as the
original client.

---

## What it looks like

```
Hentai@Home 1.6.6 (Build 181, hath-rs) starting up
Copyright (c) 2008-2026, E-Hentai.org - all rights reserved.
Loaded login settings from client_login
Connecting to the Hentai@Home Server to register client with ID ...
Reading Hentai@Home client settings from server...
Applying settings...
CacheHandler: Successfully loaded persistent cache data
Internal HTTP Server was successfully started, and is listening on port 41796
Notifying the server that we have finished starting up the client...
Start notification successful. There may be a short wait before the server registers this client on the network.
```

---

## Verification

Tested against the production server with a live Client ID. What was proven:

- **Handshake** — `server_stat` → `client_login` with the SHA-1 `actkey`
  chain; server settings applied (static ranges, throttle, disk limit,
  `disable_bwm`, `disable_logging`).
- **TLS** — serves the real server-issued `hathcert.p12` (legacy RC2 bag).
- **Serving** — `GET`/`HEAD` return 200 with byte-identical bodies;
  `/robots.txt`; 404 for unknown paths; 400 for non-GET/HEAD; error responses
  carry the original `An error has occurred. (NNN)` body.
- **Auth** — keystamp `sha1(keytime-fileid-clientkey-hotlinkthis)[:10]`
  accepted; a wrong signature **and** an expired timestamp both get 403.
- **Server commands** — `still_alive` → *"I feel FANTASTIC and I'm still
  alive"*, `refresh_settings`, and `/t/<size>/…` speed tests with exact byte
  counts.
- **Persistence** — a full save → reload round trip: stored hashes match
  `sha1sum` of the files, and the next start reports
  `Successfully loaded persistent cache data`.
- **Shutdown** — SIGINT drains, writes all three cache files, exits cleanly.

Bugs this testing exposed (all fixed) are logged in
[docs.md](docs.md#10-defects-found-during-live-testing) —
including a runaway login loop that hammered the server at 32 requests/second
and a shutdown race that corrupted the cache index.

### Known non-issues

- **`FAIL_CONNECT_TEST` at startup** means the *server* could not connect to
  your client port. That is port forwarding, not the client: open the port on
  your router (the client prints the usual guidance and stays alive so you can
  diagnose, exactly like the official build). Verify from outside with
  `nc -zv <public-ip> <port>`.
- **`FAIL_STARTUP_LOOP`** is the server banning a client after ~10 consecutive
  failed startup attempts; it clears after 15 minutes. Do not restart in a
  tight loop while debugging.

---

## Documentation

- **[README.md](README.md)** — this file: what it is, build, usage.
- **[docs.md](docs.md)** — extensive documentation of the
  rewrite: module map, startup and master-loop flow, RPC/HTTP protocol
  details with hash formulas, the persistent-cache file format, concurrency
  and shutdown design, every deliberate difference from the Java client, the
  defect log, and the verification methodology.

## License

GPL-3.0 — see [LICENSE](LICENSE). The original HentaiAtHome client is released
under the GNU GPL v3, and this is a derivative work of it; the sources it was
ported from are available from <https://hentaiathome.net/>.

## Credits

- **E-Hentai.org** — original HentaiAtHome client, whose Java sources made a
  faithful port possible.
- The Rust community — `tokio`, `openssl`, `ureq`, `sha1` did the heavy lifting.
