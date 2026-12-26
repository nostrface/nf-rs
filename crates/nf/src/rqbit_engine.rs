//! Production Rust BitTorrent P2P engine powered by `librqbit` 9.x.
//!
//! Provides real TCP + uTP + BEP-5 DHT + BEP-9 magnet metadata + tracker
//! announces + upload/download byte-rate limiting + native virtual BEP-47
//! `.pad/*` support for BEP-52 hybrid torrents (no `.pad/` files written to disk).

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use librqbit::limits::LimitsConfig;
use librqbit::{
    AddTorrent, AddTorrentOptions, ConnectionOptions, DhtSessionConfig, ListenerMode,
    ListenerOptions, ManagedTorrent, Session, SessionOptions, TorrentStatsState,
};

use crate::util::EngineOptions;

/// Sensible default peer cap when `--max-conns` is omitted, preventing
/// unbounded socket / piece-buffer RSS growth on long-running seed daemons.
const DEFAULT_MAX_CONNS: usize = 64;

#[derive(Debug, Clone)]
pub struct RqbitEngineOptions {
    pub listen_port: Option<u16>,
    pub loopback_only: bool,
    pub dht: bool,
    pub disable_trackers: bool,
    pub upload_limit: Option<u64>,
    pub download_limit: Option<u64>,
    pub max_conns: Option<usize>,
}

impl From<&EngineOptions> for RqbitEngineOptions {
    fn from(o: &EngineOptions) -> Self {
        Self {
            listen_port: o.torrent_port.map(|p| p as u16),
            loopback_only: false,
            dht: o.dht,
            disable_trackers: false,
            upload_limit: o.upload_limit.filter(|&v| v > 0),
            download_limit: o.download_limit.filter(|&v| v > 0),
            max_conns: o.max_conns.map(|v| v as usize),
        }
    }
}

pub enum RqbitSource {
    Magnet(String),
    TorrentBytes(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct RqbitFetchOutcome {
    pub complete: bool,
    pub downloaded: u64,
    pub total: u64,
    pub uploaded: u64,
    pub reason: Option<String>,
}

pub struct RqbitSeedHandle {
    handle: Arc<ManagedTorrent>,
    started: Instant,
    total_bytes: u64,
}

impl RqbitSeedHandle {
    pub fn uploaded_bytes(&self) -> u64 {
        self.handle.stats().uploaded_bytes
    }

    pub fn total_bytes(&self) -> u64 {
        let st = self.handle.stats();
        if st.total_bytes > 0 {
            st.total_bytes
        } else {
            self.total_bytes
        }
    }

    pub fn is_complete(&self) -> bool {
        self.handle.stats().finished
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    pub fn ratio(&self) -> f64 {
        let total = self.total_bytes();
        if total == 0 {
            0.0
        } else {
            self.uploaded_bytes() as f64 / total as f64
        }
    }
}

pub struct RqbitEngine {
    rt: tokio::runtime::Runtime,
    session: Arc<Session>,
    max_conns: Option<usize>,
}

impl std::fmt::Debug for RqbitEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RqbitEngine")
            .field("listen_addr", &self.session.listen_addr())
            .finish()
    }
}

fn to_nonzero_u32(v: Option<u64>) -> Option<NonZeroU32> {
    let n = v?;
    if n == 0 {
        return None;
    }
    let clamped = n.min(u32::MAX as u64) as u32;
    NonZeroU32::new(clamped)
}

/// Escape regex metacharacters for exact file-path matching in `librqbit`'s `only_files_regex`.
fn escape_regex_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' => {
                out.push('\\');
                out.push(ch);
            }
            '/' => out.push_str("[/\\\\]"),
            _ => out.push(ch),
        }
    }
    out
}

/// Build an anchored `only_files_regex` matching exactly the given relative file paths.
pub fn build_exact_files_regex(files: &[String]) -> Option<String> {
    if files.is_empty() {
        return None;
    }
    let parts: Vec<String> = files
        .iter()
        .map(|f| escape_regex_literal(f.trim_start_matches('/')))
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return None;
    }
    Some(format!("^(?:{})$", parts.join("|")))
}

fn build_session_opts(opts: &RqbitEngineOptions, listen_port: Option<u16>) -> SessionOptions {
    let listen_addr: SocketAddr = if opts.loopback_only {
        (Ipv4Addr::LOCALHOST, listen_port.unwrap_or(0)).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, listen_port.unwrap_or(0)).into()
    };

    let listen_mode = if opts.loopback_only {
        ListenerMode::TcpOnly
    } else {
        ListenerMode::TcpAndUtp
    };

    let dht = if opts.dht {
        // Leave `port: None` (matching `DhtSessionConfig::default()`): `ListenerMode::TcpAndUtp`
        // already binds UDP `listen_port` for uTP, and `Session` still announces `listen_port`
        // (`self.announce_port`) to DHT peers. Passing `port: listen_port` tries to bind a
        // second UDP socket on the same port, which always fails with `WSAEADDRINUSE` (10048)
        // on Windows and steals uTP/DHT packets on Unix.
        Some(DhtSessionConfig {
            bootstrap_addrs: None,
            port: None,
            persistence: None,
        })
    } else {
        None
    };

    let peer_limit = opts.max_conns.or(Some(DEFAULT_MAX_CONNS));

    SessionOptions {
        dht,
        disable_trackers: opts.disable_trackers,
        fastresume: false,
        persistence: None,
        listen: Some(ListenerOptions {
            mode: listen_mode,
            listen_addr,
            enable_upnp_port_forwarding: false,
            ipv4_only: opts.loopback_only,
            ..Default::default()
        }),
        connect: Some(ConnectionOptions::default()),
        disable_local_service_discovery: opts.loopback_only,
        ratelimits: LimitsConfig {
            upload_bps: to_nonzero_u32(opts.upload_limit),
            download_bps: to_nonzero_u32(opts.download_limit),
        },
        peer_limit,
        ..Default::default()
    }
}

fn is_addr_in_use_err(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("address already in use")
        || lower.contains("only one usage of each socket address")
        || lower.contains("forbidden by its access permissions")
        || lower.contains("os error 48")
        || lower.contains("os error 98")
        || lower.contains("os error 10048")
        || lower.contains("os error 10013")
        || lower.contains("eaddrinuse")
}

impl RqbitEngine {
    pub fn new(default_dir: PathBuf, opts: RqbitEngineOptions) -> Result<Self, String> {
        let _ = std::fs::create_dir_all(&default_dir);
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| format!("librqbit runtime: {e}"))?;

        let peer_limit = opts.max_conns.or(Some(DEFAULT_MAX_CONNS));
        let session_opts = build_session_opts(&opts, opts.listen_port);

        let session = match rt.block_on(Session::new_with_opts(default_dir.clone(), session_opts)) {
            Ok(s) => s,
            Err(e) => {
                let msg = format!("{e:#}");
                if opts.listen_port.is_some() && is_addr_in_use_err(&msg) {
                    let fallback_opts = build_session_opts(&opts, None);
                    rt.block_on(Session::new_with_opts(default_dir, fallback_opts))
                        .map_err(|e2| format!("librqbit session: {e2:#}"))?
                } else {
                    return Err(format!("librqbit session: {msg}"));
                }
            }
        };

        Ok(Self {
            rt,
            session,
            max_conns: peer_limit,
        })
    }

    pub fn listen_addr(&self) -> Option<SocketAddr> {
        self.session.listen_addr()
    }

    /// Verify local data under `dir` against `torrent_bytes` (with virtual
    /// BEP-47 `.pad/*` zero handling) and begin announcing & serving pieces.
    pub fn seed_torrent(
        &self,
        torrent_bytes: Vec<u8>,
        dir: &Path,
        trackers: Vec<String>,
    ) -> Result<RqbitSeedHandle, String> {
        self.seed_torrent_files(torrent_bytes, dir, trackers, None)
    }

    /// Verify local data under `dir` against `torrent_bytes` (optionally limited to
    /// `select_files` for BEP-47/52 partial slice seeding via `AddTorrentOptions::only_files_regex`)
    /// and begin announcing & serving pieces.
    pub fn seed_torrent_files(
        &self,
        torrent_bytes: Vec<u8>,
        dir: &Path,
        trackers: Vec<String>,
        select_files: Option<&[String]>,
    ) -> Result<RqbitSeedHandle, String> {
        let out_str = dir
            .to_str()
            .ok_or_else(|| format!("non-utf8 seed dir: {}", dir.display()))?
            .to_string();
        let peer_limit = self.max_conns;
        let trackers_opt = if trackers.is_empty() {
            None
        } else {
            Some(trackers)
        };
        let only_files_regex = select_files.and_then(build_exact_files_regex);

        let handle = self
            .rt
            .block_on(async {
                let resp = self
                    .session
                    .add_torrent(
                        AddTorrent::TorrentFileBytes(torrent_bytes.into()),
                        Some(AddTorrentOptions {
                            overwrite: true,
                            output_folder: Some(out_str),
                            trackers: trackers_opt,
                            only_files_regex,
                            peer_limit,
                            ..Default::default()
                        }),
                    )
                    .await
                    .map_err(|e| format!("librqbit add seed torrent: {e:#}"))?;
                let handle = resp
                    .into_handle()
                    .ok_or_else(|| "librqbit seed: missing handle".to_string())?;

                // Wait for piece verification to complete and enter Live state.
                let deadline = Instant::now() + Duration::from_secs(600);
                loop {
                    let st = handle.stats();
                    match st.state {
                        TorrentStatsState::Initializing { .. } => {}
                        TorrentStatsState::Live => {
                            if !st.finished {
                                return Err("librqbit seed: local files did not pass piece verification".into());
                            }
                            break;
                        }
                        TorrentStatsState::Paused => {
                            return Err("librqbit seed: torrent paused unexpectedly".into());
                        }
                        TorrentStatsState::Error => {
                            return Err(format!(
                                "librqbit seed error: {}",
                                st.error.unwrap_or_else(|| "unknown error".into())
                            ));
                        }
                    }
                    if Instant::now() > deadline {
                        return Err("librqbit seed: piece verification timed out".into());
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Ok::<_, String>(handle)
            })?;

        let total_bytes = handle.stats().total_bytes;
        Ok(RqbitSeedHandle {
            handle,
            started: Instant::now(),
            total_bytes,
        })
    }

    /// Download a magnet or `.torrent` straight into `dir` (zero `.pad/` files
    /// written to disk). Times out cleanly on metadata or stall so callers can
    /// fall back to SHA-256-verified HTTPS WebSeeds.
    pub fn fetch_torrent(
        &self,
        source: RqbitSource,
        dir: &Path,
        trackers: Vec<String>,
        initial_peers: Vec<SocketAddr>,
        metadata_timeout: Duration,
        stall_timeout: Duration,
    ) -> Result<RqbitFetchOutcome, String> {
        self.fetch_torrent_files(
            source,
            dir,
            trackers,
            initial_peers,
            None,
            metadata_timeout,
            stall_timeout,
        )
    }

    /// Download a magnet or `.torrent` straight into `dir`, optionally selecting
    /// only specific files (BEP-47/52 slice or single-file proxy fetch) via
    /// `AddTorrentOptions::only_files_regex`.
    #[allow(clippy::too_many_arguments)]
    pub fn fetch_torrent_files(
        &self,
        source: RqbitSource,
        dir: &Path,
        trackers: Vec<String>,
        initial_peers: Vec<SocketAddr>,
        select_files: Option<&[String]>,
        metadata_timeout: Duration,
        stall_timeout: Duration,
    ) -> Result<RqbitFetchOutcome, String> {
        let _ = std::fs::create_dir_all(dir);
        let out_str = dir
            .to_str()
            .ok_or_else(|| format!("non-utf8 output dir: {}", dir.display()))?
            .to_string();
        let add = match source {
            RqbitSource::Magnet(m) => AddTorrent::Url(m.into()),
            RqbitSource::TorrentBytes(b) => AddTorrent::TorrentFileBytes(b.into()),
        };
        let trackers_opt = if trackers.is_empty() {
            None
        } else {
            Some(trackers)
        };
        let peers_opt = if initial_peers.is_empty() {
            None
        } else {
            Some(initial_peers)
        };
        let only_files_regex = select_files.and_then(build_exact_files_regex);
        let peer_limit = self.max_conns;

        self.rt.block_on(async {
            let add_fut = self.session.add_torrent(
                add,
                Some(AddTorrentOptions {
                    overwrite: true,
                    output_folder: Some(out_str),
                    trackers: trackers_opt,
                    initial_peers: peers_opt,
                    only_files_regex,
                    peer_limit,
                    ..Default::default()
                }),
            );
            let resp = match tokio::time::timeout(metadata_timeout, add_fut).await {
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    return Ok(RqbitFetchOutcome {
                        complete: false,
                        downloaded: 0,
                        total: 0,
                        uploaded: 0,
                        reason: Some(format!("add-failed: {e:#}")),
                    });
                }
                Err(_) => {
                    return Ok(RqbitFetchOutcome {
                        complete: false,
                        downloaded: 0,
                        total: 0,
                        uploaded: 0,
                        reason: Some("metadata-timeout".into()),
                    });
                }
            };
            let handle = resp
                .into_handle()
                .ok_or_else(|| "librqbit fetch: missing handle".to_string())?;

            let mut last_bytes = 0u64;
            let mut last_progress = Instant::now();
            loop {
                let st = handle.stats();
                if st.finished {
                    return Ok(RqbitFetchOutcome {
                        complete: true,
                        downloaded: st.progress_bytes,
                        total: st.total_bytes,
                        uploaded: st.uploaded_bytes,
                        reason: None,
                    });
                }
                if let Some(err) = st.error {
                    return Ok(RqbitFetchOutcome {
                        complete: false,
                        downloaded: st.progress_bytes,
                        total: st.total_bytes,
                        uploaded: st.uploaded_bytes,
                        reason: Some(err),
                    });
                }
                if st.progress_bytes != last_bytes {
                    last_bytes = st.progress_bytes;
                    last_progress = Instant::now();
                } else if last_progress.elapsed() > stall_timeout {
                    return Ok(RqbitFetchOutcome {
                        complete: false,
                        downloaded: st.progress_bytes,
                        total: st.total_bytes,
                        uploaded: st.uploaded_bytes,
                        reason: Some("stalled".into()),
                    });
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        })
    }

    pub fn shutdown(self) {
        self.rt.block_on(self.session.stop());
        drop(self.session);
        self.rt.shutdown_timeout(Duration::from_secs(2));
    }
}

fn is_loopback_url(url: &str) -> bool {
    let l = url.to_ascii_lowercase();
    l.contains("127.0.0.1") || l.contains("localhost") || l.contains("[::1]")
}

/// True when running inside an offline loopback unit test rather than against
/// real public swarms:
/// - explicit `NF_ENGINE=loopback` or `NF_DHT_NODE` / `OW_DHT_NODE`,
/// - all trackers point exclusively to loopback, or
/// - no trackers at all AND either DHT is disabled or all relays are loopback.
pub fn is_loopback_test_mode(trackers: &[String], relays: &[String], dht: bool) -> bool {
    if let Ok(v) = std::env::var("NF_ENGINE") {
        if v.trim().eq_ignore_ascii_case("loopback") {
            return true;
        }
    }
    if std::env::var("NF_DHT_NODE").is_ok() || std::env::var("OW_DHT_NODE").is_ok() {
        return true;
    }
    if !trackers.is_empty() {
        return trackers.iter().all(|t| is_loopback_url(t));
    }
    !dht || (!relays.is_empty() && relays.iter().all(|r| is_loopback_url(r)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addr_in_use_matches_unix_and_windows_winsock_10048() {
        assert!(is_addr_in_use_err("Address already in use (os error 48)"));
        assert!(is_addr_in_use_err("Address already in use (os error 98)"));
        assert!(is_addr_in_use_err(
            "Only one usage of each socket address (protocol/network address/port) is normally permitted. (os error 10048)"
        ));
        assert!(is_addr_in_use_err("bind failed: os error 10048"));
        assert!(!is_addr_in_use_err("permission denied (os error 13)"));
    }
}
