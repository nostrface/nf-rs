//! `nf-relay` CLI binary — drop-in Rust + SQLite-WAL replacement for `server/relay`.

use std::collections::HashSet;
use std::path::PathBuf;

use nf_relay::{start_relay, RelayConfig};

const USAGE: &str = "\
NostrFace relay (nf-relay) — high-efficiency SQLite-WAL Nostr relay

usage: nf-relay [--port=N] [--host=ADDR] [--data=EVENTS.db|EVENTS.json]
                [--lineage=FILE.json] [--hf-metrics=FILE.json]
                [--trusted-scrapers=PUBKEY_CSV]

  --port=N                 TCP port to listen on (default 7284)
  --host=ADDR              bind address (default 0.0.0.0)
  --data=PATH              SQLite database path (e.g. /var/lib/nostrface/events.db).
                           If PATH ends with .json, stores SQLite at sibling .db and
                           automatically migrates existing events.json (+.wal) on first boot.
  --lineage=FILE.json      serve OAP Bitcoin lineage metadata at GET /oap-lineage.json
                           (default: <dirname(--data)>/oap-bitcoin/lineage-state.json)
  --hf-metrics=FILE.json   merge Hugging Face popularity sidecar into /stats.json & /catalog-index.json
                           (default: <dirname(--data)>/hf-metrics.json)
  --trusted-scrapers=CSV   comma-separated 64-hex pubkeys prioritized for kind-2005 swarm health
                           (or NF_TRUSTED_SCRAPERS env)
  --version, -V            print nf-relay version and exit
  --help, -h               print this help message and exit
";

fn parse_args() -> Result<RelayConfig, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut port: u16 = 7284;
    let mut host = "0.0.0.0".to_string();
    let mut data_path: Option<PathBuf> = None;
    let mut lineage_path: Option<PathBuf> = None;
    let mut hf_metrics_path: Option<PathBuf> = None;
    let mut trusted_scrapers: HashSet<String> = HashSet::new();

    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--help" || a == "-h" {
            println!("{USAGE}");
            std::process::exit(0);
        }
        if a == "--version" || a == "-V" {
            println!("nf-relay {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }

        let mut take_val = |flag: &str| -> Result<Option<String>, String> {
            let eq_prefix = format!("{flag}=");
            if let Some(rest) = a.strip_prefix(&eq_prefix) {
                return Ok(Some(rest.to_string()));
            }
            if a == flag {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or_else(|| format!("{flag} requires a value"))?;
                return Ok(Some(v.clone()));
            }
            Ok(None)
        };

        if let Some(v) = take_val("--port")? {
            port = v
                .parse::<u16>()
                .map_err(|_| format!("invalid --port value: {v}"))?;
        } else if let Some(v) = take_val("--host")? {
            host = v;
        } else if let Some(v) = take_val("--data")? {
            data_path = Some(PathBuf::from(v));
        } else if let Some(v) = take_val("--lineage")? {
            lineage_path = Some(PathBuf::from(v));
        } else if let Some(v) = take_val("--hf-metrics")? {
            hf_metrics_path = Some(PathBuf::from(v));
        } else if let Some(v) = take_val("--trusted-scrapers")? {
            for pk in v.split(',') {
                let clean = pk.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    trusted_scrapers.insert(clean);
                }
            }
        } else if a.starts_with("--scrape-") {
            // Backwards-compatible ignore for legacy Node relay flags (scraping runs off-relay)
        } else {
            return Err(format!("unknown argument: {a} (try --help)"));
        }
        i += 1;
    }

    Ok(RelayConfig {
        host,
        port,
        data_path,
        lineage_path,
        hf_metrics_path,
        trusted_scrapers,
        chat_limit: None,
    })
}

#[tokio::main]
async fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("nf-relay: {e}");
            std::process::exit(2);
        }
    };
    let host_display = cfg.host.clone();
    let handle = match start_relay(cfg).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("nf-relay startup failed: {e}");
            std::process::exit(1);
        }
    };

    let db_msg = handle
        .db_path
        .as_ref()
        .map(|p| format!(" (SQLite WAL: {})", p.display()))
        .unwrap_or_default();
    println!(
        "nf-relay v{} listening on ws://{}:{}{}",
        env!("CARGO_PKG_VERSION"),
        host_display,
        handle.port,
        db_msg
    );

    shutdown_signal().await;
    handle.close().await;
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
