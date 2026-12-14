//! BitTorrent engine — peers-first download (goal #7859).
//!
//! Parity of the engine half of `apps/cli/src/download.ts`:
//!   1. resolve trackers from the kind-2003 event's `t` tags + explicit
//!      `--tracker` flags, dropping `DEFAULT_TRACKERS` when
//!      `--no-default-trackers` is set and DHT when `--no-dht` is set;
//!   2. announce to each tracker (BEP-15 UDP / BEP-3 HTTP) and collect peers;
//!   3. fetch the bytes from peers over the BitTorrent peer wire (BEP-10
//!      handshake + BEP-3 request/piece) and verify every file against the
//!      event's sha256 tag before the bytes are written to the destination;
//!   4. when the peers do not have (or do not verify) the bytes, return an
//!      error so the caller falls back to the BEP-19/flat web-seed path.
//!
//! `--seed` / `--seed-ratio` / `--seed-time` turn a completed download into
//! a seeding session: the engine listens on a local TCP port and serves
//! pieces until the ratio or time policy is satisfied.
//!
//! Offline constraints: `NF_ENGINE=none` / `OW_ENGINE=none` disable the
//! engine entirely (the caller then uses web seeds only and opens no
//! BitTorrent, DHT or tracker socket). The DHT is local-only: a BEP-5
//! `get_peers` query from a UDP socket bound to 127.0.0.1 against the
//! loopback bootstrap in `NF_DHT_NODE`/`OW_DHT_NODE` — no public bootstrap
//! exists, and `--no-dht` sends no DHT datagram at all. Only std + crates
//! already in Cargo.lock are used.

use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::util::{EngineOptions, SeedPolicy};

/// Piece length used by this engine (BEP-3 minimum).
pub const PIECE_LENGTH: u32 = 16_384;

/// One file the engine can fetch/seed, with its expected sha256 tag.
#[derive(Debug, Clone)]
pub struct P2pFile {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// Source plan for the peers-first fetch (trackers + DHT).
#[derive(Debug, Clone)]
pub struct SourcePlan {
    pub trackers: Vec<String>,
    pub dht: bool,
}

/// Resolve the sources the engine will use:
///   * event `t` tags + explicit `--tracker` values first,
///   * `DEFAULT_TRACKERS` appended unless `--no-default-trackers`,
///   * DHT enabled only when `--no-dht` is absent (the local DHT is a
///     BEP-5 query from a 127.0.0.1-bound socket to the loopback bootstrap
///     in `NF_DHT_NODE`/`OW_DHT_NODE`; no public bootstrap is ever dialled).
pub fn plan_sources(
    opts: &EngineOptions,
    event_trackers: &[String],
    explicit_trackers: &[String],
    no_default_trackers: bool,
) -> SourcePlan {
    let mut combined: Vec<String> = Vec::new();
    for t in event_trackers.iter().chain(explicit_trackers.iter()) {
        let s = t.trim();
        if !s.is_empty() && !combined.iter().any(|x| x == s) {
            combined.push(s.to_string());
        }
    }
    let trackers = nf_core::trackers::resolve_trackers(
        &nf_core::trackers::ResolveTrackersOptions {
            trackers: combined,
            no_default_trackers,
        },
    );
    SourcePlan {
        trackers,
        dht: opts.dht,
    }
}

#[derive(Debug)]
pub struct Engine {
    pub opts: EngineOptions,
    /// Aggregate upload throttle shared by every seeding session of this
    /// engine (parity of the client-level `uploadLimit` in webtorrent.ts:99).
    pub throttle: Arc<SharedThrottle>,
    /// Shared production librqbit P2P session (lazily initialized for live swarms).
    rqbit: Arc<std::sync::Mutex<Option<Arc<crate::rqbit_engine::RqbitEngine>>>>,
}

/// Aggregate bytes/sec throttle shared across concurrent seeding sessions.
///
/// Parity of the engine-level upload cap: every session of one engine adds
/// its measured bytes to the same counter, so `--upload-limit` is an
/// aggregate measured bytes/sec cap across all swarms, not a per-session cap.
#[derive(Debug)]
pub struct SharedThrottle {
    pub uploaded: Arc<AtomicU64>,
    pub start: Instant,
    pub limit: Option<u64>,
}

impl SharedThrottle {
    /// Reserve `length` bytes against the engine-wide aggregate counter and
    /// wait until `start + predicted/limit` has elapsed BEFORE serving them,
    /// so the aggregate send rate stays at or below the limit. The reservation
    /// is atomic, so concurrent sessions see the aggregate prediction (an
    /// aggregate bytes/sec cap across all swarms, not a per-session cap).
    pub fn wait(&self, length: u64) {
        // Reserve atomically so concurrent sessions observe the aggregate
        // prediction instead of each racing from the same base counter.
        let predicted = self.uploaded.fetch_add(length, Ordering::Relaxed) + length;
        let Some(limit) = self.limit else { return };
        let min_elapsed_ns = (predicted as u128) * 1_000_000_000u128 / (limit as u128);
        let min_elapsed = Duration::from_nanos(std::cmp::min(min_elapsed_ns, u64::MAX as u128) as u64);
        let elapsed = self.start.elapsed();
        if elapsed < min_elapsed {
            std::thread::sleep(min_elapsed - elapsed);
        }
    }
}

pub fn load_engine(opts: &EngineOptions) -> Result<Engine, String> {
    // apps/cli/src/engine/index.ts:31 lowercases the env value before the
    // comparison, so match NF_ENGINE/OW_ENGINE case-insensitively (trim too,
    // so stray whitespace cannot bypass the disable).
    let engine = std::env::var("NF_ENGINE")
        .ok()
        .or_else(|| std::env::var("OW_ENGINE").ok())
        .unwrap_or_default();
    if engine.trim().eq_ignore_ascii_case("none") {
        return Err("disabled by NF_ENGINE=none (or OW_ENGINE=none)".into());
    }
    Ok(Engine {
        opts: opts.clone(),
        throttle: Arc::new(SharedThrottle {
            uploaded: Arc::new(AtomicU64::new(0)),
            start: Instant::now(),
            limit: opts.upload_limit.filter(|l| *l > 0),
        }),
        rqbit: Arc::new(std::sync::Mutex::new(None)),
    })
}

/// Outcome of a successful peers-first fetch.
#[derive(Debug, Clone)]
pub struct FetchOutcome {
    /// bytes received from peers
    pub downloaded: u64,
    /// peers that answered the handshake
    pub peers: usize,
    /// verified file bytes in the order of `files`
    pub bytes: Vec<Vec<u8>>,
}

/// Seed session statistics (parity of the `seeded` line in cli.ts).
#[derive(Debug, Clone)]
pub struct SeedStats {
    pub uploaded: u64,
    pub ratio: f64,
    pub seeded_ms: u64,
}

impl Engine {
    /// Peers-first fetch: announce to every tracker in `trackers`, then try
    /// peers over the BitTorrent peer wire until one serves bytes whose
    /// sha256 matches every file's tag. When the tracker peers lack the
    /// bytes and DHT is enabled (no `--no-dht`), the local DHT node — a
    /// BEP-5 `get_peers` query from a UDP socket bound to 127.0.0.1 with no
    /// public bootstrap — is queried for peers before the caller falls back
    /// to web seeds. Returns an error when no peer has the bytes.
    pub fn fetch(
        &self,
        info_hash_hex: &str,
        trackers: &[String],
        files: &[P2pFile],
        peer_timeout_ms: Option<u64>,
    ) -> Result<FetchOutcome, String> {
        let info_hash = parse_info_hash(info_hash_hex)?;
        let timeout = Duration::from_millis(peer_timeout_ms.unwrap_or(15_000).max(250));
        let peer_id = make_peer_id();
        let max_conns = self.opts.max_conns.unwrap_or(4) as usize;
        let mut answered = 0usize;
        let mut last_err: Option<String> = None;

        // 1. tracker announces — collect compact peer lists.
        let mut peers: Vec<SocketAddr> = Vec::new();
        for tracker in trackers {
            match announce_tracker(tracker, &info_hash, &peer_id, files_total(files), timeout) {
                Ok(mut list) => peers.append(&mut list),
                Err(_) => continue, // a dead tracker is not fatal
            }
        }
        peers.truncate(max_conns);

        // 2. peer wire — try the tracker peers until one verifies every file.
        if let Some(outcome) = self.try_peer_list(
            &peers,
            &info_hash,
            &peer_id,
            files,
            timeout,
            &mut answered,
            &mut last_err,
        ) {
            return Ok(outcome);
        }

        // 3. local DHT: when the tracker peers lack the bytes and DHT is
        // enabled (no --no-dht), query the local DHT node with a BEP-5
        // get_peers datagram (socket bound to 127.0.0.1, bootstrap only from
        // NF_DHT_NODE/OW_DHT_NODE — no public bootstrap) and try the peers
        // it returns BEFORE the caller falls back to web seeds.
        if self.opts.dht {
            if let Some(bootstrap) = crate::dht::bootstrap_from_env() {
                match crate::dht::DhtNode::bind_local() {
                    Ok(node) => match node.get_peers(&info_hash, bootstrap, timeout) {
                        Ok(mut dht_peers) => {
                            dht_peers.truncate(max_conns);
                            if let Some(outcome) = self.try_peer_list(
                                &dht_peers,
                                &info_hash,
                                &peer_id,
                                files,
                                timeout,
                                &mut answered,
                                &mut last_err,
                            ) {
                                return Ok(outcome);
                            }
                        }
                        Err(e) => last_err = Some(format!("dht {bootstrap}: {e}")),
                    },
                    Err(e) => last_err = Some(e),
                }
            }
        }

        Err(last_err.unwrap_or_else(|| "no peers answered the tracker announces".into()))
    }

    /// Try each peer over the peer wire; return the first fetch whose every
    /// file verifies against the event's sha256 tag before any byte is
    /// written. Records why peers failed in `last_err` when none serves the
    /// bytes.
    fn try_peer_list(
        &self,
        peers: &[SocketAddr],
        info_hash: &[u8; 20],
        peer_id: &[u8; 20],
        files: &[P2pFile],
        timeout: Duration,
        answered: &mut usize,
        last_err: &mut Option<String>,
    ) -> Option<FetchOutcome> {
        for peer in peers {
            match fetch_from_peer(*peer, info_hash, peer_id, files, timeout) {
                Ok(bytes) => {
                    *answered += 1;
                    // verify every file's sha256 before writing (event tags)
                    let mut mismatch = None;
                    for (f, b) in files.iter().zip(bytes.iter()) {
                        let actual = crate::util::sha256_hex_bytes(b);
                        if actual != f.sha256.to_lowercase() {
                            mismatch = Some(f.name.clone());
                            break;
                        }
                    }
                    match mismatch {
                        None => {
                            let downloaded: u64 = bytes.iter().map(|b| b.len() as u64).sum();
                            return Some(FetchOutcome {
                                downloaded,
                                peers: *answered,
                                bytes,
                            });
                        }
                        Some(name) => {
                            *last_err = Some(format!("peer {peer}: sha256 mismatch for {name}"));
                        }
                    }
                }
                Err(e) => *last_err = Some(format!("peer {peer}: {e}")),
            }
        }
        None
    }

    /// Seed session: listen on `port` and serve pieces until the policy
    /// (`--seed-ratio` / `--seed-time`) is satisfied. Only called with
    /// already-verified bytes (never seed unverified bytes).
    pub fn seed(
        &self,
        info_hash_hex: &str,
        files: &[P2pFile],
        data: &[Vec<u8>],
        policy: &SeedPolicy,
        port: u16,
    ) -> Result<SeedStats, String> {
        let info_hash = parse_info_hash(info_hash_hex)?;
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))
            .map_err(|e| format!("seed listen {port}: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("seed nonblocking: {e}"))?;

        let uploaded = Arc::new(AtomicU64::new(0));
        let total: u64 = files.iter().map(|f| f.size).sum();
        let start = Instant::now();
        // parity of EngineOptions.uploadLimit (webtorrent.ts:99, -1 = unlimited):
        // a real aggregate bytes/sec cap shared across all sessions.
        let shared = self.throttle.clone();

        loop {
            if let Some(r) = policy.ratio {
                if total > 0 && uploaded.load(Ordering::Relaxed) as f64 / total as f64 >= r {
                    break;
                }
            }
            if let Some(t) = policy.time_ms {
                if start.elapsed() >= Duration::from_millis(t) {
                    break;
                }
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let ih = info_hash;
                    let files = files.to_vec();
                    let data = data.to_vec();
                    let up = uploaded.clone();
                    let sh = shared.clone();
                    std::thread::spawn(move || {
                        let _ = serve_seed_peer(stream, &ih, &files, &data, sh, up);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    return Err(format!("seed accept: {e}"));
                }
            }
        }

        let uploaded = uploaded.load(Ordering::Relaxed);
        let ratio = if total > 0 {
            uploaded as f64 / total as f64
        } else {
            0.0
        };
        Ok(SeedStats {
            uploaded,
            ratio,
            seeded_ms: start.elapsed().as_millis() as u64,
        })
    }

    /// Start a disk-based seeding session: listen on `port` (127.0.0.1 only,
    /// keeping offline/hermetic runs) and stream the files under `paths`
    /// from disk to connected peers. The session runs in its own thread
    /// until `stop()` is called or the shared throttle is exhausted; the
    /// aggregate bytes/sec cap of `--upload-limit` is shared across all
    /// sessions of this engine.
    pub fn start_seed_dir(
        &self,
        info_hash_hex: &str,
        files: &[P2pFile],
        paths: &[PathBuf],
        port: u16,
    ) -> Result<SeedHandle, String> {
        let info_hash = parse_info_hash(info_hash_hex)?;
        if files.len() != paths.len() {
            return Err("seed_dir: files/paths length mismatch".into());
        }
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
            .map_err(|e| format!("seed listen {port}: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("seed nonblocking: {e}"))?;

        let stop = Arc::new(AtomicBool::new(false));
        let uploaded = Arc::new(AtomicU64::new(0));
        let shared = self.throttle.clone();
        let ih = info_hash;
        let total_size = files_total(files);
        let _files = files.to_vec(); // unused (no behavior change; silences the pre-existing unused-variable warning)
        let paths = Arc::new(paths.to_vec());
        let stop2 = stop.clone();
        let session_uploaded = uploaded.clone();
        let joiner = std::thread::Builder::new()
            .name("nf-seed-dir".into())
            .spawn(move || {
                loop {
                    if stop2.load(Ordering::Relaxed) {
                        break;
                    }
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let sh = shared.clone();
                            let up = uploaded.clone();
                            let p = Arc::clone(&paths);
                            std::thread::spawn(move || {
                                let _ = serve_seed_dir_peer(stream, &ih, &p, sh, up);
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        Err(e) => return Err(format!("seed accept: {e}")),
                    }
                }
                Ok(())
            })
            .map_err(|e| format!("seed thread: {e}"))?;

        Ok(SeedHandle {
            info_hash_hex: info_hash_hex.to_string(),
            total_size,
            session_uploaded,
            stop,
            joiner: Some(joiner),
            rqbit_handle: None,
        })
    }

    /// Start a real public-swarm seeding session powered by `librqbit` 9.x
    /// (TCP + uTP + BEP-5 DHT + trackers + virtual BEP-47 `.pad/*` + rate caps).
    pub fn start_seed_rqbit(
        &self,
        info_hash_hex: &str,
        torrent_bytes: Vec<u8>,
        dir: &std::path::Path,
        trackers: Vec<String>,
    ) -> Result<SeedHandle, String> {
        self.start_seed_rqbit_files(info_hash_hex, torrent_bytes, dir, trackers, None)
    }

    /// Start a real public-swarm seeding session (full or partial slice via `select_files`).
    pub fn start_seed_rqbit_files(
        &self,
        info_hash_hex: &str,
        torrent_bytes: Vec<u8>,
        dir: &std::path::Path,
        trackers: Vec<String>,
        select_files: Option<&[String]>,
    ) -> Result<SeedHandle, String> {
        let eng = {
            let mut guard = self.rqbit.lock().unwrap();
            if let Some(existing) = guard.as_ref() {
                Arc::clone(existing)
            } else {
                let opts = crate::rqbit_engine::RqbitEngineOptions::from(&self.opts);
                let created = Arc::new(crate::rqbit_engine::RqbitEngine::new(dir.to_path_buf(), opts)?);
                *guard = Some(Arc::clone(&created));
                created
            }
        };
        let rq = eng.seed_torrent_files(torrent_bytes, dir, trackers, select_files)?;
        let total_size = rq.total_bytes();
        Ok(SeedHandle {
            info_hash_hex: info_hash_hex.to_string(),
            total_size,
            session_uploaded: Arc::new(AtomicU64::new(0)),
            stop: Arc::new(AtomicBool::new(false)),
            joiner: None,
            rqbit_handle: Some(rq),
        })
    }
}

/// Handle of a running disk-based seeding session (loopback mock OR real librqbit).
pub struct SeedHandle {
    pub info_hash_hex: String,
    pub total_size: u64,
    session_uploaded: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    joiner: Option<std::thread::JoinHandle<Result<(), String>>>,
    rqbit_handle: Option<crate::rqbit_engine::RqbitSeedHandle>,
}

impl SeedHandle {
    /// Bytes this session has measured up to now.
    pub fn uploaded(&self) -> u64 {
        if let Some(rq) = &self.rqbit_handle {
            rq.uploaded_bytes()
        } else {
            self.session_uploaded.load(Ordering::Relaxed)
        }
    }

    /// Ask the session to stop accepting/serving peers.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    /// Join the session thread and report its stats.
    pub fn join(mut self) -> Result<SeedStats, String> {
        if let Some(rq) = self.rqbit_handle.take() {
            let uploaded = rq.uploaded_bytes();
            let ratio = rq.ratio();
            let seeded_ms = rq.elapsed_ms();
            return Ok(SeedStats {
                uploaded,
                ratio,
                seeded_ms,
            });
        }
        let joiner = self.joiner.take().expect("join once");
        let uploaded = self.session_uploaded.load(Ordering::Relaxed);
        let ratio = if self.total_size > 0 {
            uploaded as f64 / self.total_size as f64
        } else {
            0.0
        };
        joiner
            .join()
            .map_err(|_| "seed thread panicked".to_string())??;
        Ok(SeedStats {
            uploaded,
            ratio,
            seeded_ms: 0,
        })
    }
}

fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn be_u16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn files_total(files: &[P2pFile]) -> u64 {
    files.iter().map(|f| f.size).sum()
}

fn parse_info_hash(hex: &str) -> Result<[u8; 20], String> {
    if hex.len() != 40 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("invalid v1 infohash \"{hex}\""));
    }
    let mut out = [0u8; 20];
    for i in 0..20 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| "bad infohash")?;
    }
    Ok(out)
}

fn make_peer_id() -> [u8; 20] {
    let mut id = [0u8; 20];
    id[0..7].copy_from_slice(b"-NF0001");
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ (std::process::id() as u64) << 32;
    // xorshift64 fill (no rand crate needed)
    let mut x = seed | 1;
    for b in id[7..].iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *b = (x & 0xff) as u8;
    }
    id
}

fn pct_encode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("%{b:02X}"))
        .collect::<Vec<_>>()
        .join("")
}

/// Announce to one tracker (udp:// = BEP-15, http(s):// = BEP-3 HTTP).
/// Returns compact peer addresses.
fn announce_tracker(
    tracker: &str,
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    left: u64,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, String> {
    let lower = tracker.to_lowercase();
    if lower.starts_with("udp://") {
        announce_udp(tracker, info_hash, peer_id, left, timeout)
    } else if lower.starts_with("http://") || lower.starts_with("https://") {
        announce_http(tracker, info_hash, peer_id, left, timeout)
    } else {
        Err(format!("unsupported tracker scheme in {tracker}"))
    }
}

fn split_host_port(host_port: &str, default_port: u16) -> Result<(Ipv4Addr, u16), String> {
    // resolve only literal IPs — offline build, no public DNS
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| format!("bad port in {host_port}"))?),
        None => (host_port, default_port),
    };
    let ip: Ipv4Addr = host
        .parse()
        .map_err(|_| format!("tracker host {host} is not a literal IP (offline build)"))?;
    Ok((ip, port))
}

/// BEP-15 UDP tracker announce (compact peers).
fn announce_udp(
    tracker: &str,
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    left: u64,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, String> {
    let rest = &tracker[6..];
    let host_port = rest.split('/').next().unwrap_or("");
    let (ip, port) = split_host_port(host_port, 6969)?;

    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("udp bind: {e}"))?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("udp timeout: {e}"))?;

    let mut req = Vec::with_capacity(98);
    req.extend_from_slice(&0xffff_ffff_ffff_ffffu64.to_be_bytes()); // connection_id
    req.extend_from_slice(&1u32.to_be_bytes()); // action: announce
    let tx = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u32)
        .unwrap_or(0x1234))
        | 1;
    req.extend_from_slice(&tx.to_be_bytes());
    req.extend_from_slice(info_hash);
    req.extend_from_slice(peer_id);
    req.extend_from_slice(&0u64.to_be_bytes()); // downloaded
    req.extend_from_slice(&left.to_be_bytes()); // left
    req.extend_from_slice(&0u64.to_be_bytes()); // uploaded
    req.extend_from_slice(&0u32.to_be_bytes()); // event: none
    req.extend_from_slice(&0u32.to_be_bytes()); // ip
    req.extend_from_slice(&0u32.to_be_bytes()); // key
    req.extend_from_slice(&(-1i32).to_be_bytes()); // num_want
    req.extend_from_slice(&0u16.to_be_bytes()); // port (0 = use sender)

    socket
        .send_to(&req, SocketAddr::new(ip.into(), port))
        .map_err(|e| format!("udp send {tracker}: {e}"))?;
    let mut buf = [0u8; 2048];
    let (n, from) = socket
        .recv_from(&mut buf)
        .map_err(|e| format!("udp recv {tracker}: {e}"))?;
    let _ = from;
    if n < 20 {
        return Err(format!("short tracker response for {tracker}"));
    }
    let action = be_u32(&buf[0..4]);
    if action != 1 {
        return Err(format!("tracker {tracker}: action {action}"));
    }
    let resp_tx = be_u32(&buf[12..16]);
    if resp_tx != tx {
        return Err(format!("tracker {tracker}: transaction mismatch"));
    }
    let num = be_u32(&buf[16..20]) as usize;
    let mut peers = Vec::new();
    for i in 0..num {
        let off = 20 + i * 6;
        if off + 6 > n {
            break;
        }
        let ip = Ipv4Addr::new(buf[off], buf[off + 1], buf[off + 2], buf[off + 3]);
        let port = be_u16(&buf[off + 4..off + 6]);
        peers.push(SocketAddr::new(ip.into(), port));
    }
    Ok(peers)
}

/// BEP-3 HTTP tracker announce (compact or dict peers), bencode-decoded.
fn announce_http(
    tracker: &str,
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    left: u64,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, String> {
    let rest = tracker
        .strip_prefix("http://")
        .or_else(|| tracker.strip_prefix("https://"))
        .ok_or_else(|| "bad http tracker")?;
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (ip, port) = split_host_port(host_port, 80)?;
    let query = format!(
        "info_hash={}&peer_id={}&port=0&compact=1&downloaded=0&uploaded=0&left={left}",
        pct_encode(info_hash),
        pct_encode(peer_id)
    );
    let req = format!(
        "GET {path}?{query} HTTP/1.0\r\nHost: {host_port}\r\nAccept: */*\r\n\r\n"
    );
    let addr = SocketAddr::new(ip.into(), port);
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect {addr}: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("timeout: {e}"))?;
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write {tracker}: {e}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("read {tracker}: {e}"))?;
    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| format!("malformed tracker response {tracker}"))?;
    let body = &raw[hdr_end + 4..];
    let value = nf_core::bencode::bdecode(body)
        .map_err(|e| format!("bencode {tracker}: {e}"))?;
    let Some(peers_val) = value.get("peers") else {
        return Ok(Vec::new());
    };
    let mut peers = Vec::new();
    if let Some(bytes) = peers_val.as_bytes() {
        // compact peer string
        for chunk in bytes.chunks(6) {
            if chunk.len() == 6 {
                let ip = Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]);
                let port = u16::from_be_bytes([chunk[4], chunk[5]]);
                peers.push(SocketAddr::new(ip.into(), port));
            }
        }
    } else if let Some(list) = peers_val.as_list() {
        for p in list {
            if let (Some(ip), Some(port)) = (p.get("ip").and_then(|v| v.as_str()), p.get("port").and_then(|v| v.as_int())) {
                if let Ok(ip) = ip.parse::<Ipv4Addr>() {
                    if port > 0 && port <= 65535 {
                        peers.push(SocketAddr::new(ip.into(), port as u16));
                    }
                }
            }
        }
    }
    Ok(peers)
}

fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<()> {
    stream.read_exact(buf)
}

/// Fetch all files from one peer over the BitTorrent peer wire.
/// Pieces are per-file (each file starts at piece index 0, 16 KiB blocks).
fn fetch_from_peer(
    addr: SocketAddr,
    info_hash: &[u8; 20],
    peer_id: &[u8; 20],
    files: &[P2pFile],
    timeout: Duration,
) -> Result<Vec<Vec<u8>>, String> {
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("connect: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("timeout: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("timeout: {e}"))?;

    // BEP-10 handshake
    let mut hs = Vec::with_capacity(68);
    hs.push(19);
    hs.extend_from_slice(b"BitTorrent protocol");
    hs.extend_from_slice(&[0u8; 8]);
    hs.extend_from_slice(info_hash);
    hs.extend_from_slice(peer_id);
    stream
        .write_all(&hs)
        .map_err(|e| format!("handshake write: {e}"))?;
    let mut resp = [0u8; 68];
    read_exact(&mut stream, &mut resp)
        .map_err(|e| format!("handshake read: {e}"))?;
    if &resp[1..20] != b"BitTorrent protocol" {
        return Err("bad handshake pstr".into());
    }
    if resp[28..48] != *info_hash {
        return Err("peer infohash mismatch".into());
    }

    let mut out: Vec<Vec<u8>> = Vec::with_capacity(files.len());
    for f in files {
        let mut buf: Vec<u8> = Vec::with_capacity(f.size as usize);
        let mut offset: u32 = 0;
        while (offset as u64) < f.size {
            let len = std::cmp::min(PIECE_LENGTH, (f.size - offset as u64) as u32);
            // request(index=0, begin=offset, length=len)
            let mut msg = Vec::with_capacity(13);
            msg.extend_from_slice(&(13u32).to_be_bytes());
            msg.push(6);
            msg.extend_from_slice(&0u32.to_be_bytes());
            msg.extend_from_slice(&offset.to_be_bytes());
            msg.extend_from_slice(&len.to_be_bytes());
            stream
                .write_all(&msg)
                .map_err(|e| format!("request write: {e}"))?;
            let block = read_piece_block(&mut stream, timeout)?;
            if block.len() != len as usize {
                return Err(format!(
                    "piece {offset} length {} != {len}",
                    block.len()
                ));
            }
            buf.extend_from_slice(&block);
            offset += len;
        }
        out.push(buf);
    }
    Ok(out)
}

/// Read messages until one `piece` message arrives; returns its block.
fn read_piece_block(stream: &mut TcpStream, timeout: Duration) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + timeout;
    let mut len_buf = [0u8; 4];
    loop {
        if Instant::now() > deadline {
            return Err("piece stall timeout".into());
        }
        read_exact(stream, &mut len_buf)
            .map_err(|e| format!("msg len: {e}"))?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 {
            continue; // keep-alive
        }
        if len > 1 << 21 {
            return Err(format!("oversized message {len}"));
        }
        let mut payload = vec![0u8; len];
        read_exact(stream, &mut payload)
            .map_err(|e| format!("msg payload: {e}"))?;
        let id = payload[0];
        if id == 7 && payload.len() >= 9 {
            // piece(index u32, begin u32, block)
            return Ok(payload[9..].to_vec());
        }
        // choke/unchoke/have/port/other: ignore
    }
}

/// Server side of the peer wire for the seeding session.
fn serve_seed_peer(
    mut stream: TcpStream,
    info_hash: &[u8; 20],
    _files: &[P2pFile],
    data: &[Vec<u8>],
    shared: Arc<SharedThrottle>,
    uploaded: Arc<AtomicU64>,
) -> std::io::Result<()> {
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .ok();
    let mut hs = [0u8; 68];
    stream.read_exact(&mut hs)?;
    if &hs[1..20] != b"BitTorrent protocol" || hs[28..48] != *info_hash {
        return Ok(());
    }
    // handshake reply
    let mut resp = Vec::with_capacity(68);
    resp.push(19);
    resp.extend_from_slice(b"BitTorrent protocol");
    resp.extend_from_slice(&[0u8; 8]);
    resp.extend_from_slice(info_hash);
    resp.extend_from_slice(b"-NFSEED0000000000000");
    stream.write_all(&resp)?;
    // unchoke
    stream.write_all(&[0, 0, 0, 1, 1])?;

    let mut len_buf = [0u8; 4];
    loop {
        match stream.read_exact(&mut len_buf) {
            Ok(_) => {}
            Err(_) => return Ok(()),
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 {
            continue;
        }
        if len > 1 << 21 {
            return Ok(());
        }
        let mut payload = vec![0u8; len];
        if stream.read_exact(&mut payload).is_err() {
            return Ok(());
        }
        let id = payload[0];
        if id == 6 && payload.len() >= 13 {
            // request(index, begin, length)
            let index = be_u32(&payload[1..5]) as usize;
            let begin = be_u32(&payload[5..9]) as usize;
            let length = be_u32(&payload[9..13]) as usize;
            let Some(bytes) = data.get(index) else {
                continue;
            };
            let Some(end) = begin.checked_add(length) else {
                continue;
            };
            if end > bytes.len() {
                continue;
            }
            let mut msg = Vec::with_capacity(9 + length);
            msg.extend_from_slice(&((9 + length) as u32).to_be_bytes());
            msg.push(7); // piece
            msg.extend_from_slice(&(index as u32).to_be_bytes());
            msg.extend_from_slice(&(begin as u32).to_be_bytes());
            msg.extend_from_slice(&bytes[begin..end]);
            // throttle to the aggregate bytes/sec upload limit shared across
            // all sessions of this engine: wait until `start +
            // predicted/limit` has elapsed BEFORE serving more bytes.
            shared.wait(length as u64);
            if stream.write_all(&msg).is_err() {
                return Ok(());
            }
            uploaded.fetch_add(length as u64, Ordering::Relaxed);
            // note: the aggregate counter is already reserved inside wait()
        }
        // other messages (have/choke/interested/etc.): ignore
    }
}

/// Server side of the peer wire for the disk-based seeding session: streams
/// the file at `paths[index]` from disk (the cross-seed staging symlinks
/// point at the original blobs). The throttle is the engine-wide aggregate
/// cap shared across concurrent swarm sessions.
fn serve_seed_dir_peer(
    mut stream: TcpStream,
    info_hash: &[u8; 20],
    paths: &[PathBuf],
    shared: Arc<SharedThrottle>,
    uploaded: Arc<AtomicU64>,
) -> std::io::Result<()> {
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .ok();
    let mut hs = [0u8; 68];
    stream.read_exact(&mut hs)?;
    if &hs[1..20] != b"BitTorrent protocol" || hs[28..48] != *info_hash {
        return Ok(());
    }
    // handshake reply
    let mut resp = Vec::with_capacity(68);
    resp.push(19);
    resp.extend_from_slice(b"BitTorrent protocol");
    resp.extend_from_slice(&[0u8; 8]);
    resp.extend_from_slice(info_hash);
    resp.extend_from_slice(b"-NFSEED0000000000000");
    stream.write_all(&resp)?;
    // unchoke
    stream.write_all(&[0, 0, 0, 1, 1])?;

    let mut len_buf = [0u8; 4];
    loop {
        match stream.read_exact(&mut len_buf) {
            Ok(_) => {}
            Err(_) => return Ok(()),
        }
        let len = u32::from_be_bytes(len_buf) as usize;
        if len == 0 {
            continue;
        }
        if len > 1 << 21 {
            return Ok(());
        }
        let mut payload = vec![0u8; len];
        if stream.read_exact(&mut payload).is_err() {
            return Ok(());
        }
        let id = payload[0];
        if id == 6 && payload.len() >= 13 {
            // request(index, begin, length)
            let index = be_u32(&payload[1..5]) as usize;
            let begin = be_u32(&payload[5..9]) as usize;
            let length = be_u32(&payload[9..13]) as usize;
            let Some(path) = paths.get(index) else {
                continue;
            };
            let Ok(mut file) = std::fs::File::open(path) else {
                continue;
            };
            if file.seek(SeekFrom::Start(begin as u64)).is_err() {
                continue;
            }
            let mut block = vec![0u8; length];
            if file.read_exact(&mut block).is_err() {
                continue;
            }
            // aggregate bytes/sec throttle shared across all sessions.
            shared.wait(length as u64);
            let mut msg = Vec::with_capacity(9 + length);
            msg.extend_from_slice(&((9 + length) as u32).to_be_bytes());
            msg.push(7); // piece
            msg.extend_from_slice(&(index as u32).to_be_bytes());
            msg.extend_from_slice(&(begin as u32).to_be_bytes());
            msg.extend_from_slice(&block);
            if stream.write_all(&msg).is_err() {
                return Ok(());
            }
            uploaded.fetch_add(length as u64, Ordering::Relaxed);
            // note: the aggregate counter is already reserved inside wait()
        }
        // other messages (have/choke/interested/etc.): ignore
    }
}