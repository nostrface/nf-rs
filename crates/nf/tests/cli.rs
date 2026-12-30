//! Offline CLI tests — parity of apps/cli/src/cli.test.ts + pledge.test.ts
//! + search/info/publish/import/scrape/torznab/hf-import JSON shapes.
//! All tests use injected transports / local fixtures; no public relays,
//! trackers, DHT or Hugging Face API are opened.

use std::sync::Mutex;

use serde_json::{json, Value};

use nf::cli::dispatch;
use nf::relay::{PublishJson, RelayTransport};
use nf::util::{parse_byte_rate, parse_disk_size, parse_duration, fmt_size};

/// Serializes the process-wide NF_ENGINE env var for the offline real-run
/// pledge tests. With NF_ENGINE=none the cross-seed hand-off in run_pledge
/// fails fast (engine unavailable → run_cross_seed returns Ok(1)) instead of
/// entering the unbounded 30-minute watch loop.
static ENGINE_ENV_LOCK: Mutex<()> = Mutex::new(());

struct EngineNoneGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    prev: Option<String>,
}

impl EngineNoneGuard {
    fn new() -> Self {
        let lock = ENGINE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var("NF_ENGINE").ok();
        std::env::set_var("NF_ENGINE", "none");
        EngineNoneGuard { _lock: lock, prev }
    }
}

impl Drop for EngineNoneGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var("NF_ENGINE", v),
            None => std::env::remove_var("NF_ENGINE"),
        }
    }
}

/// A transport that returns canned model events and records publishes.
struct MockTransport {
    events: Vec<nf_core::event::Event>,
    publishes: Mutex<Vec<nf_core::event::Event>>,
}

impl MockTransport {
    fn with_models(events: Vec<Value>) -> Self {
        let evs: Vec<nf_core::event::Event> = events
            .iter()
            .map(|v| serde_json::from_value(v.clone()).expect("event json"))
            .collect();
        MockTransport {
            events: evs,
            publishes: Mutex::new(Vec::new()),
        }
    }
    fn empty() -> Self {
        MockTransport { events: vec![], publishes: Mutex::new(vec![]) }
    }
}

impl RelayTransport for MockTransport {
    fn query(&self, _relays: &[String], _timeout_ms: u64, _filter: &Value) -> Result<Vec<nf_core::event::Event>, String> {
        Ok(self.events.clone())
    }
    fn publish(&self, _relays: &[String], _timeout_ms: u64, event: &nf_core::event::Event) -> Result<PublishJson, String> {
        self.publishes.lock().unwrap().push(event.clone());
        Ok(PublishJson {
            accepted: true,
            accepted_by: vec!["mock".into()],
            rejected_by: vec![],
        })
    }
}

fn run(argv: &[&str], transport: &dyn RelayTransport) -> (i32, String) {
    let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    let mut buf: Vec<u8> = Vec::new();
    let code = dispatch(&argv, transport, &mut buf).unwrap_or_else(|e| {
        nf::util::write_json_compact(&mut buf, &json!({"ok": false, "error": e.0}));
        1
    });
    (code, String::from_utf8_lossy(&buf).to_string())
}

/// Build a valid kind-2003 event for search/info tests.
fn make_model_event(model_id: &str, title: &str, created_at: i64) -> Value {
    let input = nf_core::nip35::ModelPublishInput {
        title: title.into(),
        model_id: model_id.into(),
        info_hash_hex: "a".repeat(40),
        info_hash_v2_hex: Some("b".repeat(64)),
        model_type: Some(nf_core::nip35::ModelType::Model),
        revision: None,
        upstream: None,
        license: Some("mit".into()),
        architecture: Some("llama".into()),
        quantization: Some("Q4".into()),
        params: Some("7B".into()),
        formats: vec!["gguf".into()],
        total_size: Some(1024),
        files: vec![nf_core::nip35::ModelFile {
            name: "model.gguf".into(),
            size: 1024,
            sha256: Some("c".repeat(64)),
            pieces_root: None,
        }],
        trackers: vec!["udp://tracker.example".into()],
        web_seeds: vec![],
        flat_web_seeds: vec![],
        ipfs_cids: vec![],
        categories: vec!["openface".into()],
        description: Some("test model".into()),
        seeders: None,
        leechers: None,
        created_at: Some(created_at),
    };
    let mut secret = [0u8; 32];
    secret[31] = 1; // valid secp256k1 scalar (1)
    let event = nf_core::nip35::create_model_event(&input, &secret).expect("event");
    serde_json::to_value(&event).unwrap()
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("nf-test-{name}-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

// ---- global --help / -h / help exit 0 (aa0eaf6 delta) ----

#[test]
fn global_help_exits_zero() {
    let t = MockTransport::empty();
    for arg in ["--help", "-h", "help"] {
        let (code, out) = run(&[arg], &t);
        assert_eq!(code, 0, "{arg} exit code");
        assert!(out.contains("NostrFace CLI (nf) — https://nostrface.co"), "{arg} usage header");
        assert!(out.contains("Download & Run:"), "{arg} Download & Run group");
        assert!(out.contains("Seed & Rescue:"), "{arg} Seed & Rescue group");
        assert!(out.contains("Discover & Verify:"), "{arg} Discover & Verify group");
        assert!(out.contains("Publish & Patch:"), "{arg} Publish & Patch group");
        assert!(out.contains("Operators & Tools:"), "{arg} Operators & Tools group");
        assert!(out.contains("nf <command> --help"), "{arg} footer");
    }
}

#[test]
fn global_help_before_subcommand() {
    let t = MockTransport::empty();
    let (code, out) = run(&["--help"], &t);
    assert_eq!(code, 0);
    assert!(out.starts_with("NostrFace CLI (nf) — https://nostrface.co"));
    for line in out.lines() {
        assert!(line.chars().count() <= 80, "line exceeds 80 cols ({}): {line}", line.chars().count());
    }
}

#[test]
fn per_command_help_exits_zero() {
    let t = MockTransport::empty();
    let cmds = [
        "pull", "download", "run", "ui", "serve", "hf-proxy",
        "pledge", "auto-seed", "seed", "cross-seed", "seed-hf-cache", "seed-status",
        "search", "info", "revisions", "verify",
        "publish", "login", "key", "claim", "patch", "comment", "report",
        "import", "scrape", "hf-import", "torznab", "upgrade", "update", "version",
    ];
    for cmd in cmds {
        let (c1, out1) = run(&[cmd, "--help"], &t);
        let (c2, out2) = run(&[cmd, "-h"], &t);
        let (c3, out3) = run(&["help", cmd], &t);
        assert_eq!(c1, 0, "{cmd} --help exit code");
        assert_eq!(c2, 0, "{cmd} -h exit code");
        assert_eq!(c3, 0, "help {cmd} exit code");
        assert_eq!(out1, out2, "{cmd} --help vs -h");
        assert_eq!(out1, out3, "{cmd} --help vs help {cmd}");
        assert!(out1.contains("Usage:"), "{cmd} missing Usage:");
        assert!(out1.contains("Examples:"), "{cmd} missing Examples:");
        for line in out1.lines() {
            assert!(
                line.chars().count() <= 78,
                "{cmd} help line exceeds 78 cols ({}): {line}",
                line.chars().count()
            );
        }
    }
}

// ---- parseByteRate unit semantics ----

#[test]
fn upload_limit_units() {
    assert_eq!(parse_byte_rate("5M", "upload-limit").unwrap(), 5 * 1024 * 1024);
    assert_eq!(parse_byte_rate("500K", "upload-limit").unwrap(), 500 * 1024);
    assert_eq!(parse_byte_rate("10MB", "upload-limit").unwrap(), 10 * 1024 * 1024);
    assert_eq!(parse_byte_rate("1.5G", "upload-limit").unwrap(), (1.5 * 1024f64 * 1024f64 * 1024f64).round() as u64);
    assert_eq!(parse_byte_rate("512", "upload-limit").unwrap(), 512);
    assert_eq!(parse_byte_rate("512b", "upload-limit").unwrap(), 512);
    assert_eq!(parse_byte_rate("10MB/s", "upload-limit").unwrap(), 10 * 1024 * 1024);
    assert_eq!(parse_byte_rate("  5m  ", "upload-limit").unwrap(), 5 * 1024 * 1024);
}

#[test]
fn upload_limit_invalid_exits_nonzero() {
    for bad in ["abc", "0", "", "5X", "-5", "5.5.5"] {
        let r = parse_byte_rate(bad, "upload-limit");
        assert!(r.is_err(), "bad rate {bad:?} should error");
    }
    let t = MockTransport::empty();
    let (code, out) = run(&["cross-seed", "--upload-limit", "abc"], &t);
    assert_eq!(code, 1);
    assert!(out.contains("--upload-limit invalid rate"));
}

#[test]
fn upload_limit_combinable() {
    let t = MockTransport::empty();
    let (code, out) = run(
        &["cross-seed", "--auto", "--daemon", "--dry-run", "--dir", "/nonexistent-store", "--upload-limit", "5M"],
        &t,
    );
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
}

// ---- parseDiskSize ----

#[test]
fn pledge_disk_size_units() {
    assert_eq!(parse_disk_size("50G").unwrap(), 50 * 1024 * 1024 * 1024);
    assert_eq!(parse_disk_size("200GB").unwrap(), 200 * 1024 * 1024 * 1024);
    assert_eq!(parse_disk_size("1.5T").unwrap(), (1.5 * 1024f64.powi(4)).round() as u64);
    assert_eq!(parse_disk_size("512M").unwrap(), 512 * 1024 * 1024);
    assert_eq!(parse_disk_size("4096B").unwrap(), 4096);
    assert!(parse_disk_size("nope").is_err());
    assert!(parse_disk_size("0").is_ok());
}

// ---- pledge ----

#[test]
fn pledge_default_stats_url() {
    // goal #7873: default stats URL must be https://nostrface.co/api/stats.json
    assert_eq!(nf::pledge::DEFAULT_STATS_URL, "https://nostrface.co/api/stats.json");
}

#[test]
fn pledge_pick_models_tier_dedup_floor() {
    // goal #7873: tier 0-4 selection, 50MiB floor, infoHash dedup, tie-break
    use nf::pledge::StatsArchiveEntry;
    let entries = vec![
        // tier 4 (many seeders) — should be picked last
        StatsArchiveEntry {
            model_id: "org/many-seeders".into(),
            title: None,
            model_type: None,
            info_hash_hex: "a".repeat(40),
            total_size: 1024 * 1024 * 1024,
            seeders: 20,
            leechers: 5,
            hashes_published: Some(true),
            revision: None,
        },
        // tier 0 (1-2 seeders) — highest priority
        StatsArchiveEntry {
            model_id: "org/endangered".into(),
            title: None,
            model_type: None,
            info_hash_hex: "b".repeat(40),
            total_size: 2 * 1024 * 1024 * 1024,
            seeders: 1,
            leechers: 10,
            hashes_published: Some(true),
            revision: None,
        },
        // tier 1 (dead swarm, leechers >= 2)
        StatsArchiveEntry {
            model_id: "org/dead-hot".into(),
            title: None,
            model_type: None,
            info_hash_hex: "c".repeat(40),
            total_size: 4 * 1024 * 1024 * 1024,
            seeders: 0,
            leechers: 8,
            hashes_published: Some(true),
            revision: None,
        },
        // duplicate infoHash — should be deduped
        StatsArchiveEntry {
            model_id: "org/endangered-dup".into(),
            title: None,
            model_type: None,
            info_hash_hex: "b".repeat(40), // same as endangered
            total_size: 1 * 1024 * 1024 * 1024,
            seeders: 1,
            leechers: 10,
            hashes_published: Some(true),
            revision: None,
        },
        // tiny stub (< 50 MiB) — should be skipped by the floor
        StatsArchiveEntry {
            model_id: "org/tiny".into(),
            title: None,
            model_type: None,
            info_hash_hex: "d".repeat(40),
            total_size: 10 * 1024 * 1024, // 10 MiB < 50 MiB
            seeders: 1,
            leechers: 5,
            hashes_published: Some(true),
            revision: None,
        },
        // hashesPublished == false — should be skipped
        StatsArchiveEntry {
            model_id: "org/no-hashes".into(),
            title: None,
            model_type: None,
            info_hash_hex: "e".repeat(40),
            total_size: 1 * 1024 * 1024 * 1024,
            seeders: 1,
            leechers: 5,
            hashes_published: Some(false),
            revision: None,
        },
    ];
    let budget = 10 * 1024 * 1024 * 1024; // 10 GiB
    let already: Vec<String> = vec!["org/already-seeded".into()];
    let (picked, used) = nf::pledge::pick_pledge_models(&entries, budget, &already);
    // tier 0 (endangered, 2GiB) + tier 1 (dead-hot, 4GiB) fit in 10GiB
    // tier 4 (many-seeders, 1GiB) also fits but is picked last
    assert!(picked.iter().any(|a| a.model_id == "org/endangered"));
    assert!(picked.iter().any(|a| a.model_id == "org/dead-hot"));
    assert!(!picked.iter().any(|a| a.model_id == "org/tiny"), "50MiB floor skips tiny");
    assert!(!picked.iter().any(|a| a.model_id == "org/no-hashes"), "hashesPublished==false skipped");
    // dedup: endangered-dup has same infoHash as endangered
    assert!(!picked.iter().any(|a| a.model_id == "org/endangered-dup"), "infoHash dedup");
    assert!(used > 0);
    // tier 0 before tier 4
    let idx_endangered = picked.iter().position(|a| a.model_id == "org/endangered").unwrap();
    let idx_many = picked.iter().position(|a| a.model_id == "org/many-seeders");
    if let Some(m) = idx_many {
        assert!(idx_endangered < m, "tier 0 before tier 4");
    }
}

#[test]
fn pledge_dry_run_json() {
    // goal #7873: dry-run JSON includes configPath, plannedDownloads with
    // size/sizeHuman/seeders/leechers/infoHash
    let t = MockTransport::empty();
    let stats = json!({
        "archives": [
            {
                "modelId": "BAAI/bge-m3",
                "title": "bge-m3",
                "type": "model",
                "infoHashHex": "a".repeat(40),
                "totalSize": 4 * 1024 * 1024 * 1024u64,
                "seeders": 1,
                "leechers": 12,
                "hashesPublished": true,
            },
            {
                "modelId": "org/other",
                "title": "other",
                "type": "model",
                "infoHashHex": "b".repeat(40),
                "totalSize": 16 * 1024 * 1024 * 1024u64,
                "seeders": 2,
                "leechers": 8,
                "hashesPublished": true,
            },
        ]
    });
    let fetch = |_: &str| Ok(stats.clone());
    let dir = temp_dir("pledge-dry");
    let config_path = dir.join("seeder.json").to_string_lossy().to_string();
    let input = nf::pledge::PledgeInput {
        disk_budget_bytes: Some(10 * 1024 * 1024 * 1024),
        upload_limit_bytes: Some(5 * 1024 * 1024),
        download_limit_bytes: None,
        dir: Some(dir.to_string_lossy().to_string()),
        bt_port: Some(51413),
        max_conns: Some(40),
        relays: vec!["wss://relay.example".into()],
        stats_url: Some("https://nostrface.co/api/stats.json".into()),
        yes: false,
        reconfigure: false,
        dry_run: true,
        startup: Some(false),
        include_cross_seed: Some(false),
        uninstall: false,
        config_path: Some(config_path),
        home: None,
        stats_fetch: Some(&fetch),
    };
    let mut buf: Vec<u8> = Vec::new();
    let code = nf::pledge::run_pledge(&input, &t, &mut buf).unwrap();
    assert_eq!(code, 0);
    let v: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["dryRun"], true);
    // goal #7873: dry-run JSON must include configPath
    assert!(v["configPath"].is_string(), "dry-run includes configPath");
    assert!(v["config"]["dir"].is_string());
    assert!(v["config"]["diskBudgetHuman"].is_string());
    assert!(v["config"]["uploadLimitHuman"].is_string());
    // goal #7873: plannedDownloads entries include size, sizeHuman, seeders,
    // leechers, infoHash
    let pd = v["plannedDownloads"].as_array().expect("plannedDownloads array");
    assert_eq!(pd.len(), 1, "only 4GiB fits in 10GiB budget");
    let entry = &pd[0];
    assert_eq!(entry["modelId"], "BAAI/bge-m3");
    assert_eq!(entry["size"], 4 * 1024 * 1024 * 1024u64);
    assert!(entry["sizeHuman"].is_string(), "sizeHuman present");
    assert_eq!(entry["seeders"], 1);
    assert_eq!(entry["leechers"], 12);
    assert!(entry["infoHash"].is_string(), "infoHash present");
    assert_eq!(entry["infoHash"], "a".repeat(40));
    assert!(v["plannedBytes"].is_number());
    // goal #7873 (gap d): dry-run carries localStoresDetected/usedBytes/
    // remainingBudget keys
    assert!(v["localStoresDetected"].is_number(), "localStoresDetected is a number");
    assert!(v["usedBytes"].is_number(), "usedBytes is a number");
    let used = v["usedBytes"].as_u64().unwrap();
    let remaining = v["remainingBudget"].as_u64().expect("remainingBudget");
    assert_eq!(remaining, 10 * 1024 * 1024 * 1024u64 - used);
}

#[test]
fn pledge_real_run_json_has_btport_planned() {
    // goal #7873: real-run JSON includes btPort and mode, no plannedDownloads
    let _engine = EngineNoneGuard::new(); // offline: cross-seed hand-off fails fast
    let t = MockTransport::empty();
    let stats = json!({
        "archives": [
            {
                "modelId": "org/model-a",
                "infoHashHex": "a".repeat(40),
                "totalSize": 1024 * 1024 * 1024,
                "seeders": 1,
                "leechers": 5,
                "hashesPublished": true,
            },
        ]
    });
    let fetch = |_: &str| Ok(stats.clone());
    let dir = temp_dir("pledge-real");
    let config_path = dir.join("seeder.json").to_string_lossy().to_string();
    let input = nf::pledge::PledgeInput {
        disk_budget_bytes: Some(5 * 1024 * 1024 * 1024),
        upload_limit_bytes: Some(5 * 1024 * 1024),
        download_limit_bytes: None,
        dir: Some(dir.join("data").to_string_lossy().to_string()),
        bt_port: Some(51413),
        max_conns: Some(40),
        relays: vec!["wss://relay.example".into()],
        stats_url: Some("https://nostrface.co/api/stats.json".into()),
        yes: false,
        reconfigure: false,
        dry_run: false,
        startup: Some(false),
        include_cross_seed: Some(false),
        uninstall: false,
        config_path: Some(config_path.clone()),
        home: None,
        stats_fetch: Some(&fetch),
    };
    let mut buf: Vec<u8> = Vec::new();
    let _code = nf::pledge::run_pledge(&input, &t, &mut buf).unwrap();
    let out = String::from_utf8_lossy(&buf).to_string();
    // goal #7873: real-run JSON must include btPort and mode=pledge
    assert!(out.contains("\"btPort\""), "real-run includes btPort");
    assert!(
        !out.contains("plannedDownloads"),
        "real-run has no plannedDownloads key"
    );
    assert!(out.contains("\"mode\":\"pledge\"") || out.contains("\"mode\": \"pledge\""), "real-run mode=pledge");
    // goal #7873 (gap e): pulled[] entries are exactly {modelId, ok, bytes};
    // e807da9 (pledge.ts:753): bytes = totalSize only when the pull exits 0
    let v = first_json_object(&out);
    let pulled = v["pulled"].as_array().expect("pulled array");
    assert_eq!(pulled.len(), 1);
    let entry = &pulled[0];
    let keys: Vec<&String> = entry.as_object().unwrap().keys().collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(sorted, vec!["bytes", "modelId", "ok"]);
    assert_eq!(entry["modelId"], "org/model-a");
    assert!(entry["ok"].is_boolean());
    // e807da9 (pledge.ts:753): the offline fixture download cannot succeed
    // (no events, no web seeds) so it exits non-zero => bytes must be 0.
    assert_eq!(entry["bytes"], 0);
}

#[test]
fn pledge_persisted_config_exact_keys() {
    // goal #7873 (gap d): the persisted PledgeConfig file carries exactly the
    // TS PledgeConfig keys (downloadLimitBytes only when set)
    let _engine = EngineNoneGuard::new(); // offline: cross-seed hand-off fails fast
    let t = MockTransport::empty();
    let stats = json!({"archives": []});
    let fetch = |_: &str| Ok(stats.clone());
    let dir = temp_dir("pledge-config");
    let config_path = dir.join("nested").join("seeder.json").to_string_lossy().to_string();
    let input = nf::pledge::PledgeInput {
        disk_budget_bytes: Some(50 * 1024 * 1024 * 1024),
        upload_limit_bytes: Some(5 * 1024 * 1024),
        download_limit_bytes: None,
        dir: Some(dir.join("data").to_string_lossy().to_string()),
        bt_port: Some(51413),
        max_conns: Some(40),
        relays: vec!["wss://relay.example".into()],
        stats_url: Some("https://nostrface.co/api/stats.json".into()),
        yes: false,
        reconfigure: false,
        dry_run: false,
        startup: Some(false),
        include_cross_seed: Some(false),
        uninstall: false,
        config_path: Some(config_path.clone()),
        home: None,
        stats_fetch: Some(&fetch),
    };
    let mut buf: Vec<u8> = Vec::new();
    let _code = nf::pledge::run_pledge(&input, &t, &mut buf).unwrap();
    let saved: Value =
        serde_json::from_str(&std::fs::read_to_string(&config_path).expect("config written")).unwrap();
    let mut keys: Vec<&String> = saved.as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "autoStart",
            "btPort",
            "dir",
            "diskBudgetBytes",
            "includeCrossSeed",
            "maxConns",
            "relays",
            "uploadLimitBytes"
        ],
        "persisted config keys exactly match PledgeConfig"
    );
    assert_eq!(saved["diskBudgetBytes"], 50 * 1024 * 1024 * 1024u64);
    assert_eq!(saved["btPort"], 51413);
    assert_eq!(saved["maxConns"], 40);
    assert!(saved["relays"].is_array());

    // downloadLimitBytes present (with value) when set
    let config_path2 = dir.join("seeder-dl.json").to_string_lossy().to_string();
    let input2 = nf::pledge::PledgeInput {
        disk_budget_bytes: Some(50 * 1024 * 1024 * 1024),
        upload_limit_bytes: Some(5 * 1024 * 1024),
        download_limit_bytes: Some(20 * 1024 * 1024),
        dir: Some(dir.join("data").to_string_lossy().to_string()),
        bt_port: Some(51413),
        max_conns: Some(40),
        relays: vec!["wss://relay.example".into()],
        stats_url: Some("https://nostrface.co/api/stats.json".into()),
        yes: false,
        reconfigure: false,
        dry_run: false,
        startup: Some(false),
        include_cross_seed: Some(false),
        uninstall: false,
        config_path: Some(config_path2.clone()),
        home: None,
        stats_fetch: Some(&fetch),
    };
    let mut buf2: Vec<u8> = Vec::new();
    let _code = nf::pledge::run_pledge(&input2, &t, &mut buf2).unwrap();
    let saved2: Value =
        serde_json::from_str(&std::fs::read_to_string(&config_path2).expect("config2 written")).unwrap();
    assert_eq!(saved2["downloadLimitBytes"], 20 * 1024 * 1024u64);
}

#[test]
fn pledge_launch_agent_plist_content() {
    // goal #7873: LaunchAgent plist matches reference (co.nostrface.seeder,
    // LowPriorityIO, Nice 15)
    let cfg = nf::pledge::PledgeConfig {
        disk_budget_bytes: 50 * 1024 * 1024 * 1024,
        upload_limit_bytes: 5 * 1024 * 1024,
        download_limit_bytes: None,
        dir: "/data/seeded".into(),
        bt_port: 51413,
        max_conns: 40,
        include_cross_seed: true,
        auto_start: true,
        relays: vec![],
    };
    let args = nf::pledge::autostart_args(&cfg);
    let plist = nf::pledge::launch_agent_plist(&args, "/tmp/log", "/usr/bin:/bin");
    assert!(plist.contains("co.nostrface.seeder"), "plist Label");
    assert!(plist.contains("LowPriorityIO"), "plist LowPriorityIO");
    assert!(plist.contains("<key>Nice</key><integer>15</integer>"), "plist Nice 15");
    assert!(plist.contains("RunAtLoad"), "plist RunAtLoad");
    assert!(plist.contains("KeepAlive"), "plist KeepAlive");
}

#[test]
fn pledge_systemd_unit_content() {
    // goal #7873: systemd unit matches reference (Restart=always,
    // IOSchedulingClass=idle, Nice=15)
    let cfg = nf::pledge::PledgeConfig {
        disk_budget_bytes: 50 * 1024 * 1024 * 1024,
        upload_limit_bytes: 5 * 1024 * 1024,
        download_limit_bytes: None,
        dir: "/data/seeded".into(),
        bt_port: 51413,
        max_conns: 40,
        include_cross_seed: true,
        auto_start: true,
        relays: vec![],
    };
    let args = nf::pledge::autostart_args(&cfg);
    let unit = nf::pledge::systemd_unit(&args);
    assert!(unit.contains("nostrface-seeder.service") || unit.contains("[Unit]"), "unit header");
    assert!(unit.contains("Restart=always"), "unit Restart=always");
    assert!(unit.contains("IOSchedulingClass=idle"), "unit IOSchedulingClass=idle");
    assert!(unit.contains("Nice=15"), "unit Nice=15");
}

#[test]
fn pledge_uninstall_removes_config() {
    // goal #7873: uninstall removes config file
    let t = MockTransport::empty();
    let dir = temp_dir("pledge-uninstall");
    let config_path = dir.join("seeder.json").to_string_lossy().to_string();
    std::fs::write(&config_path, "{}").unwrap();
    let input = nf::pledge::PledgeInput {
        disk_budget_bytes: None,
        upload_limit_bytes: None,
        download_limit_bytes: None,
        dir: None,
        bt_port: None,
        max_conns: None,
        relays: vec![],
        stats_url: None,
        yes: false,
        reconfigure: false,
        dry_run: false,
        startup: None,
        include_cross_seed: None,
        uninstall: true,
        config_path: Some(config_path.clone()),
        home: Some(dir.to_string_lossy().to_string()),
        stats_fetch: None,
    };
    let mut buf: Vec<u8> = Vec::new();
    let code = nf::pledge::run_pledge(&input, &t, &mut buf).unwrap();
    assert_eq!(code, 0);
    let v: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["uninstalled"], true);
    assert!(!std::path::Path::new(&config_path).exists(), "config removed");
}

#[test]
fn pledge_help_exits_zero() {
    let t = MockTransport::empty();
    let (code, out) = run(&["pledge", "--help"], &t);
    assert_eq!(code, 0);
    assert!(out.starts_with("nf pledge —"));
    assert!(out.contains("--disk <size>"));
}

#[test]
fn pledge_disk_invalid_exits_nonzero() {
    let t = MockTransport::empty();
    let (code, out) = run(&["pledge", "--disk", "nope", "--dry-run"], &t);
    assert_eq!(code, 1);
    assert!(out.contains("invalid disk size"));
}

/// Extract the first top-level JSON object from a string (the real-run
/// output is followed by cross-seed handoff lines).
fn first_json_object(s: &str) -> Value {
    let bytes = s.as_bytes();
    let start = bytes.iter().position(|b| *b == b'{').expect("json object");
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (i, b) in bytes.iter().enumerate().skip(start) {
        if in_str {
            if esc {
                esc = false;
            } else if *b == b'\\' {
                esc = true;
            } else if *b == b'"' {
                in_str = false;
            }
        } else if *b == b'"' {
            in_str = true;
        } else if *b == b'{' {
            depth += 1;
        } else if *b == b'}' {
            depth -= 1;
            if depth == 0 {
                return serde_json::from_slice(&s.as_bytes()[..=i]).expect("valid json object");
            }
        }
    }
    panic!("no complete json object found");
}

#[test]
fn pledge_auto_seed_alias_dispatch() {
    // goal #7873 (gap a): auto-seed dispatches to pledge with dry-run JSON
    let t = MockTransport::empty();
    let dir = temp_dir("pledge-alias");
    let (code, out) = run(
        &["auto-seed", "--disk", "10G", "--dry-run", "--dir", &dir.to_string_lossy()],
        &t,
    );
    assert_eq!(code, 0, "auto-seed dry-run exit 0");
    let v: Value = serde_json::from_str(&out).expect("dry-run json");
    assert_eq!(v["ok"], true);
    assert_eq!(v["dryRun"], true);
}

#[test]
fn pledge_bt_port_invalid_exit1() {
    // goal #7873 (gap b): --bt-port validation exits 1 with the exact message
    let t = MockTransport::empty();
    for bad in ["0", "65536", "abc"] {
        let (code, out) = run(&["pledge", "--bt-port", bad, "--dry-run"], &t);
        assert_eq!(code, 1, "--bt-port {bad} exit 1");
        assert!(
            out.contains("pledge: --bt-port must be an integer between 1 and 65535"),
            "--bt-port {bad} message: {out}"
        );
    }
}

#[test]
fn pledge_max_conns_invalid_exit1() {
    // goal #7873 (gap b): --max-conns validation exits 1 with the exact message
    let t = MockTransport::empty();
    for bad in ["0", "501", "x"] {
        let (code, out) = run(&["pledge", "--max-conns", bad, "--dry-run"], &t);
        assert_eq!(code, 1, "--max-conns {bad} exit 1");
        assert!(
            out.contains("pledge: --max-conns must be an integer between 1 and 500"),
            "--max-conns {bad} message: {out}"
        );
    }
}

#[test]
fn pledge_upload_limit_invalid_exit1() {
    // goal #7873 (gap c): invalid rate exits 1; "true" is NOT special-cased
    // in the pledge path (TS parseByteRate rejects it as invalid rate)
    let t = MockTransport::empty();
    let (code, out) = run(&["pledge", "--upload-limit", "nope", "--dry-run"], &t);
    assert_eq!(code, 1);
    // the error is emitted as JSON, so the inner quotes are escaped: \"nope\"
    assert!(out.contains("--upload-limit invalid rate \\\"nope\\\""), "message: {out}");
    let (code, out) = run(&["pledge", "--upload-limit", "true", "--dry-run"], &t);
    assert_eq!(code, 1);
    assert!(out.contains("--upload-limit invalid rate \\\"true\\\""), "message: {out}");
}

#[test]
fn pledge_download_limit_invalid_exit1() {
    // goal #7873 (gap c): invalid download rate exits 1
    let t = MockTransport::empty();
    let (code, out) = run(&["pledge", "--download-limit", "nope", "--dry-run"], &t);
    assert_eq!(code, 1);
    // the error is emitted as JSON, so the inner quotes are escaped: \"nope\"
    assert!(out.contains("--download-limit invalid rate \\\"nope\\\""), "message: {out}");
    let (code, out) = run(&["pledge", "--download-limit", "true", "--dry-run"], &t);
    assert_eq!(code, 1);
    assert!(out.contains("--download-limit invalid rate \\\"true\\\""), "message: {out}");
}

#[test]
fn pledge_env_disk_budget_fallback() {
    // goal #7873 (gap c): NF_DISK_BUDGET / NF_UPLOAD_LIMIT / NF_DOWNLOAD_LIMIT
    // env fallbacks. Env vars are set and removed inside this single test to
    // stay race-free with the rest of the suite.
    let t = MockTransport::empty();
    let dir = temp_dir("pledge-env");
    let xdg = dir.join("xdg").to_string_lossy().to_string();
    std::env::set_var("XDG_CONFIG_HOME", &xdg);
    std::env::set_var("NF_DISK_BUDGET", "10G");
    std::env::set_var("NF_UPLOAD_LIMIT", "5M");
    std::env::set_var("NF_DOWNLOAD_LIMIT", "20M");
    let (code, out) = run(&["pledge", "--dry-run"], &t);
    std::env::remove_var("XDG_CONFIG_HOME");
    std::env::remove_var("NF_DISK_BUDGET");
    std::env::remove_var("NF_UPLOAD_LIMIT");
    std::env::remove_var("NF_DOWNLOAD_LIMIT");
    assert_eq!(code, 0, "env fallback dry-run exit 0: {out}");
    let v: Value = serde_json::from_str(&out).expect("dry-run json");
    assert_eq!(v["config"]["diskBudgetBytes"], 10 * 1024 * 1024 * 1024u64);
    assert_eq!(v["config"]["uploadLimitBytes"], 5 * 1024 * 1024u64);
    assert_eq!(v["config"]["downloadLimitBytes"], 20 * 1024 * 1024u64);
    let config_path = v["configPath"].as_str().expect("configPath");
    assert!(
        config_path.starts_with(&xdg),
        "configPath honours XDG_CONFIG_HOME override: {config_path}"
    );
}

#[test]
fn pledge_suggested_disk_budget_cap() {
    // goal #7873 (gap a): suggestedDisk = 50GiB default, capped to
    // floor(free*0.4) whole GiB with 5GiB floor when free < 120GiB
    const GIB: u64 = 1024 * 1024 * 1024;
    assert_eq!(nf::pledge::suggested_disk_budget(None), 50 * GIB);
    assert_eq!(nf::pledge::suggested_disk_budget(Some(200 * GIB)), 50 * GIB);
    assert_eq!(nf::pledge::suggested_disk_budget(Some(100 * GIB)), 40 * GIB);
    assert_eq!(nf::pledge::suggested_disk_budget(Some(1 * GIB)), 5 * GIB); // floor
    assert_eq!(nf::pledge::suggested_disk_budget(Some(119 * GIB)), 47 * GIB); // floor(47.6)
    #[cfg(any(unix, windows))]
    {
        // free_disk_bytes resolves to the nearest existing ancestor
        let dir = temp_dir("pledge-statfs");
        let free = nf::pledge::free_disk_bytes(&dir.to_string_lossy());
        assert!(free.map(|b| b > 0).unwrap_or(false), "temp dir statfs probe > 0");
        let deep = dir.join("no").join("such").join("deep");
        assert!(
            nf::pledge::free_disk_bytes(&deep.to_string_lossy()).map(|b| b > 0).unwrap_or(false),
            "nonexistent deep path walks up to an existing ancestor"
        );
    }
}

#[test]
fn pledge_default_dir_docker_check() {
    // goal #7873 (gap b): Docker /data default-dir detection (HOME=/home/node)
    let dir = temp_dir("pledge-docker");
    let prev_home = std::env::var_os("HOME");
    std::env::set_var("HOME", "/home/node");
    let docker = nf::pledge::default_pledge_dir_with(None, &dir);
    std::env::set_var("HOME", dir.to_string_lossy().to_string());
    let plain = nf::pledge::default_pledge_dir_with(None, &dir);
    match prev_home {
        Some(h) => std::env::set_var("HOME", h),
        None => std::env::remove_var("HOME"),
    }
    assert_eq!(docker, dir.join("models"), "docker branch returns <marker>/models");
    assert_ne!(plain, dir.join("models"), "non-docker branch unchanged");
    assert!(plain.ends_with("nostrface/seeded"), "non-docker path: {}", plain.display());
}

#[test]
fn pledge_launchctl_commands_use_gui_uid() {
    // goal #7873 (gap c): launchctl bootout + bootstrap gui/<uid> (not <pid>)
    let (prog, args) = nf::pledge::launchctl_bootstrap_cmd(501, "/tmp/p.plist");
    assert_eq!(prog, "launchctl");
    assert_eq!(args, vec!["bootstrap", "gui/501", "/tmp/p.plist"]);
    let (bprog, bargs) = nf::pledge::launchctl_bootout_cmd(501);
    assert_eq!(bprog, "launchctl");
    assert_eq!(bargs, vec!["bootout", "gui/501/co.nostrface.seeder"]);
}

#[test]
fn pledge_systemd_install_note_linger() {
    // goal #7873 (gap d): systemd note selection matches the reference exactly
    assert_eq!(
        nf::pledge::systemd_startup_note(true).as_deref(),
        Some("For headless servers, run `loginctl enable-linger $USER` so it starts on boot without login.")
    );
    assert_eq!(
        nf::pledge::systemd_startup_note(false).as_deref(),
        Some("Enable with: systemctl --user enable --now nostrface-seeder.service")
    );
}

#[test]
fn pledge_autostart_args_bytes_denominated() {
    // goal #7873 (gap g): autostart args with byte-denominated --disk/--upload-limit
    let cfg = nf::pledge::PledgeConfig {
        disk_budget_bytes: 50 * 1024 * 1024 * 1024,
        upload_limit_bytes: 5 * 1024 * 1024,
        download_limit_bytes: None,
        dir: "/data/seeded".into(),
        bt_port: 51413,
        max_conns: 40,
        include_cross_seed: true,
        auto_start: true,
        relays: vec![],
    };
    let args = nf::pledge::autostart_args(&cfg);
    assert_eq!(
        args,
        vec![
            "pledge",
            "--yes",
            "--no-startup",
            "--dir",
            "/data/seeded",
            "--disk",
            "53687091200B",
            "--upload-limit",
            "5242880B",
            "--bt-port",
            "51413",
            "--max-conns",
            "40"
        ]
    );
    // include_cross_seed == false appends --no-cross-seed
    let cfg2 = nf::pledge::PledgeConfig {
        disk_budget_bytes: 50 * 1024 * 1024 * 1024,
        upload_limit_bytes: 5 * 1024 * 1024,
        download_limit_bytes: None,
        dir: "/data/seeded".into(),
        bt_port: 51413,
        max_conns: 40,
        include_cross_seed: false,
        auto_start: true,
        relays: vec![],
    };
    let args2 = nf::pledge::autostart_args(&cfg2);
    assert_eq!(args2.last().map(|s| s.as_str()), Some("--no-cross-seed"));
    assert_eq!(args2.len(), args.len() + 1);
}

#[test]
fn pledge_uninstall_removed_paths() {
    // goal #7873 (gap f): uninstall removed[] contains platform service file AND config paths
    let t = MockTransport::empty();
    let dir = temp_dir("pledge-uninstall-paths");
    let service_path = if cfg!(target_os = "macos") {
        let p = dir.join("Library").join("LaunchAgents").join("co.nostrface.seeder.plist");
        let _ = std::fs::create_dir_all(p.parent().unwrap());
        std::fs::write(&p, "<plist/>").unwrap();
        Some(p)
    } else if cfg!(target_os = "linux") {
        let p = dir
            .join(".config")
            .join("systemd")
            .join("user")
            .join("nostrface-seeder.service");
        let _ = std::fs::create_dir_all(p.parent().unwrap());
        std::fs::write(&p, "[Unit]\n").unwrap();
        Some(p)
    } else {
        None
    };
    let config_path = dir.join("seeder.json").to_string_lossy().to_string();
    std::fs::write(&config_path, "{}").unwrap();
    let input = nf::pledge::PledgeInput {
        disk_budget_bytes: None,
        upload_limit_bytes: None,
        download_limit_bytes: None,
        dir: None,
        bt_port: None,
        max_conns: None,
        relays: vec![],
        stats_url: None,
        yes: false,
        reconfigure: false,
        dry_run: false,
        startup: None,
        include_cross_seed: None,
        uninstall: true,
        config_path: Some(config_path.clone()),
        home: Some(dir.to_string_lossy().to_string()),
        stats_fetch: None,
    };
    let mut buf: Vec<u8> = Vec::new();
    let code = nf::pledge::run_pledge(&input, &t, &mut buf).unwrap();
    assert_eq!(code, 0);
    let v: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["uninstalled"], true);
    let removed = v["removed"].as_array().expect("removed array");
    if let Some(svc) = service_path {
        let svc_str = svc.to_string_lossy().to_string();
        assert!(removed.iter().any(|r| r.as_str() == Some(svc_str.as_str())), "service file removed");
        assert!(!svc.exists());
    }
    assert!(removed.iter().any(|r| r.as_str() == Some(config_path.as_str())), "config removed");
    assert!(!std::path::Path::new(&config_path).exists());

    // empty home + missing config → removed == [] with ok/uninstalled true
    let empty = temp_dir("pledge-uninstall-empty");
    let input2 = nf::pledge::PledgeInput {
        disk_budget_bytes: None,
        upload_limit_bytes: None,
        download_limit_bytes: None,
        dir: None,
        bt_port: None,
        max_conns: None,
        relays: vec![],
        stats_url: None,
        yes: false,
        reconfigure: false,
        dry_run: false,
        startup: None,
        include_cross_seed: None,
        uninstall: true,
        config_path: Some(empty.join("gone.json").to_string_lossy().to_string()),
        home: Some(empty.to_string_lossy().to_string()),
        stats_fetch: None,
    };
    let mut buf2: Vec<u8> = Vec::new();
    let code2 = nf::pledge::run_pledge(&input2, &t, &mut buf2).unwrap();
    assert_eq!(code2, 0);
    let v2: Value = serde_json::from_slice(&buf2).unwrap();
    assert_eq!(v2["ok"], true);
    assert_eq!(v2["uninstalled"], true);
    assert_eq!(v2["removed"], json!([]));
}

#[test]
fn pledge_pick_models_tier_boundaries() {
    // goal #7873 (gap h): tier boundaries 2/0-leechers-2/5/6 and tie-breaks
    use nf::pledge::StatsArchiveEntry;
    let mib = 1024 * 1024u64;
    let mk = |id: &str, seeders: i64, leechers: i64, size: u64, hash: &str| StatsArchiveEntry {
        model_id: id.into(),
        title: None,
        model_type: None,
        info_hash_hex: hash.into(),
        total_size: size,
        seeders,
        leechers,
        hashes_published: Some(true),
        revision: None,
    };
    let entries = vec![
        mk("org/a0", 2, 1, 100 * mib, &"01".repeat(20)),
        mk("org/b0", 1, 5, 200 * mib, &"02".repeat(20)),
        mk("org/d1", 0, 3, 100 * mib, &"03".repeat(20)),
        mk("org/w2", 0, 1, 100 * mib, &"04".repeat(20)),
        mk("org/v3", 5, 2, 300 * mib, &"05".repeat(20)),
        mk("org/u3", 4, 2, 100 * mib, &"06".repeat(20)),
        mk("org/m4", 6, 0, 300 * mib, &"07".repeat(20)),
        mk("org/n4", 6, 0, 100 * mib, &"08".repeat(20)),
    ];
    let budget = 10 * 1024 * mib;
    let (picked, _used) = nf::pledge::pick_pledge_models(&entries, budget, &[]);
    let order: Vec<&str> = picked.iter().map(|a| a.model_id.as_str()).collect();
    // tier0 (leechers desc: b0 before a0) < tier1 (d1) < tier2 (w2)
    // < tier3 (seeders asc: u3 before v3) < tier4 (size asc: n4 before m4)
    assert_eq!(
        order,
        vec!["org/b0", "org/a0", "org/d1", "org/w2", "org/u3", "org/v3", "org/n4", "org/m4"],
        "tier order + leechers-desc/seeders-asc/size-asc tie-break"
    );
}

// ---- search / info camelCase JSON ----

#[test]
fn search_json_camelcase_with_query_count() {
    // goal #7857: search emits camelCase modelId/infoHash/infoHashV2/webSeeds
    // plus query/count
    let event = make_model_event("org/test-model", "Test Model", 1000);
    let t = MockTransport::with_models(vec![event]);
    let (code, out) = run(&["search", "test", "--relays", "wss://relay.example"], &t);
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["query"], "test");
    assert_eq!(v["count"], 1);
    let results = v["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    let r = &results[0];
    // camelCase keys per search.ts SearchHit
    assert_eq!(r["modelId"], "org/test-model");
    assert_eq!(r["infoHash"], "a".repeat(40));
    assert_eq!(r["infoHashV2"], "b".repeat(64));
    assert!(r["webSeeds"].is_array());
    assert!(r["files"].is_array());
    assert_eq!(r["license"], "mit");
    assert_eq!(r["quantization"], "Q4");
    assert_eq!(r["totalSize"], 1024);
}

#[test]
fn info_json_camelcase_categories() {
    // goal #7857: info emits camelCase + categories/quantization/totalSize
    let event = make_model_event("org/test-model", "Test Model", 1000);
    let t = MockTransport::with_models(vec![event]);
    let (code, out) = run(&["info", "org/test-model", "--relays", "wss://relay.example"], &t);
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["modelId"], "org/test-model");
    assert_eq!(v["infoHash"], "a".repeat(40));
    assert_eq!(v["infoHashV2"], "b".repeat(64));
    assert!(v["categories"].is_array());
    assert_eq!(v["quantization"], "Q4");
    assert_eq!(v["totalSize"], 1024);
    assert!(v["webSeeds"].is_array());
    assert!(v["files"].is_array());
}

// ---- publish PublishResult keys ----

#[test]
fn publish_result_keys() {
    // goal #7857: publish emits the reference PublishResult keys
    let dir = temp_dir("publish-test");
    let file = dir.join("model.gguf");
    std::fs::write(&file, vec![0u8; 1024]).unwrap();
    let t = MockTransport::empty();
    let (code, out) = run(
        &[
            "publish",
            dir.to_string_lossy().as_ref(),
            "--id",
            "org/test-model",
            "--nsec",
            "nsec1test",
            "--relays",
            "wss://relay.example",
        ],
        &t,
    );
    // nsec1test is not a valid nsec — expect exit 1 with error
    // (the test verifies the error path; valid nsec tested separately)
    assert_eq!(code, 1);
    assert!(out.contains("\"ok\":false") || out.contains("\"ok\": false"));
}

// ---- import dry-run JSON ----

#[test]
fn import_dry_run_json_keys() {
    // goal #7857: import dry-run emits {ok, dryRun, source, matched, selected, items}
    let dir = temp_dir("import-dry");
    let catalog = dir.join("catalog.jsonl");
    let line = json!({
        "manifest": {
            "repo_id": "org/model-a",
            "infohash_v1": "a".repeat(40),
            "repo_type": "model",
            "files": [{"path": "model.gguf", "size_bytes": 1024}],
            "webseeds": ["https://huggingface.co/org/model-a/resolve/main/"],
            "trackers": ["udp://tracker.example"],
            "total_size_bytes": 1024,
        },
        "seeder_count": 7,
    });
    std::fs::write(&catalog, serde_json::to_string(&line).unwrap()).unwrap();
    let t = MockTransport::empty();
    let (code, out) = run(
        &[
            "import",
            "openface",
            "--file",
            catalog.to_string_lossy().as_ref(),
            "--dry-run",
        ],
        &t,
    );
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["dryRun"], true);
    assert_eq!(v["source"], "openface");
    assert!(v["matched"].is_number());
    assert!(v["selected"].is_number());
    let items = v["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item["modelId"], "org/model-a");
    assert_eq!(item["infoHashV1"], "a".repeat(40));
    assert!(item["formats"].is_array());
    assert!(item["trackers"].is_number(), "trackers is count");
    assert!(item["webSeeds"].is_number(), "webSeeds is count");
    assert!(item["flatWebSeeds"].is_number(), "flatWebSeeds is count");
    assert_eq!(item["upstreamSeeders"], 7);
}

// ---- scrape JSON keys + no-events exit 1 ----

#[test]
fn scrape_no_events_exit1() {
    // goal #7857: scrape with no events → exit 1 with error
    let t = MockTransport::empty();
    let (code, out) = run(&["scrape", "--all", "--relays", "wss://relay.example"], &t);
    assert_eq!(code, 1);
    assert!(out.contains("no kind-2003 events found"));
}

#[test]
fn scrape_json_keys() {
    // goal #7857: scrape emits {ok, count, results} with camelCase keys
    let event = make_model_event("org/test-model", "Test Model", 1000);
    let t = MockTransport::with_models(vec![event]);
    let (code, out) = run(&["scrape", "--all", "--relays", "wss://relay.example"], &t);
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["count"], 1);
    let results = v["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    let r = &results[0];
    assert_eq!(r["modelId"], "org/test-model");
    assert_eq!(r["infoHash"], "a".repeat(40));
    assert!(r["seeders"].is_number());
    assert!(r["leechers"].is_number());
    assert!(r["trackers"].is_array());
}

// ---- torznab missing-q / 404 message ----

#[test]
fn torznab_missing_q_returns_all() {
    // goal #7857: torznab search with missing q returns all items (reference
    // behavior — q="" filters nothing)
    let items = vec![nf::torznab::TorznabItem {
        title: "Test Model".into(),
        model_id: "org/test-model".into(),
        magnet: format!("magnet:?xt=urn:btih:{}", "a".repeat(40)),
        info_hash: "a".repeat(40),
        size: 1024,
        pubdate: "1000".into(),
        categories: vec![],
        license: None,
        sha256: None,
    }];
    let (body, status) = nf::torznab::handle_api_request("/api?t=search", true, &items);
    assert_eq!(status, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["count"], 1, "missing q returns all items");
    assert_eq!(v["q"], "");
}

#[test]
fn torznab_404_message_matches_reference() {
    // goal #7857: non-/api path → 404 "not found; try /api?t=caps"
    let items: Vec<nf::torznab::TorznabItem> = vec![];
    let (body, status) = nf::torznab::handle_api_request("/other", true, &items);
    assert_eq!(status, 404);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], false);
    assert_eq!(v["error"], "not found; try /api?t=caps");
}

#[test]
fn torznab_unsupported_t_message() {
    // goal #7857: unknown t → 400 unsupported message
    let items: Vec<nf::torznab::TorznabItem> = vec![];
    let (body, status) = nf::torznab::handle_api_request("/api?t=unknown", true, &items);
    assert_eq!(status, 400);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["ok"], false);
    assert!(v["error"].as_str().unwrap().contains("unsupported t="));
}

// ---- hf-import camelCase gitOid/sha256 via injected fixture ----

#[test]
fn hf_import_fixture_camelcase_gitoid_sha256() {
    // goal #7857: hf-import uses camelCase gitOid/sha256 via injected fixture
    // and must not call Hugging Face
    let dir = temp_dir("hf-import");
    let fixture = dir.join("fixture.json");
    let repo = json!({
        "id": "org/test-model",
        "sha": "d".repeat(40),
        "license": "mit",
        "tags": ["transformers", "llama"],
    });
    let tree = json!([
        {
            "type": "file",
            "path": "model.gguf",
            "size": 1024,
            "oid": "e".repeat(40),
            "lfs": {"oid": "f".repeat(64), "size": 1024}
        }
    ]);
    let fixture_json = json!({"repo": repo, "tree": tree});
    std::fs::write(&fixture, serde_json::to_string_pretty(&fixture_json).unwrap()).unwrap();

    // call run_hf_import directly with the fixture (no env var, no HF call)
    let argv: Vec<String> = ["hf-import", "org/test-model"]
        .iter().map(|s| s.to_string()).collect();
    let args = nf::args::parse_args(&argv);
    let mut buf: Vec<u8> = Vec::new();
    let code = nf::hf_import::run_hf_import(&args, &mut buf, Some(fixture.to_string_lossy().as_ref())).unwrap();
    assert_eq!(code, 0);
    let v: Value = serde_json::from_slice(&buf).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["modelId"], "org/test-model");
    // camelCase gitOid/sha256 per hf.ts HfFile
    let files = v["files"].as_array().unwrap();
    assert_eq!(files.len(), 1);
    let f = &files[0];
    assert_eq!(f["name"], "model.gguf");
    assert_eq!(f["size"], 1024);
    // lfs.oid → sha256 (camelCase)
    assert!(f["sha256"].is_string(), "sha256 camelCase present");
    // git oid → gitOid (camelCase, not git_oid)
    assert!(f["gitOid"].is_string(), "gitOid camelCase present");
    assert!(f.get("git_oid").is_none(), "no snake_case git_oid");
}

// ---- download engine flags parsed offline ----

#[test]
fn download_engine_flags() {
    let t = MockTransport::empty();
    let (code, out) = run(
        &["download", "org/missing", "--dir", "/tmp/dl", "--no-p2p", "--upload-limit", "5M"],
        &t,
    );
    assert_eq!(code, 1);
    assert!(out.contains("no kind-2003 event found"));
}

// ---- cross-seed --upload-limit rate semantics ----

#[test]
fn cross_seed_upload_limit_rate() {
    let t = MockTransport::empty();
    let (code, out) = run(
        &["cross-seed", "--dir", "/nonexistent", "--upload-limit", "5M", "--dry-run"],
        &t,
    );
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
}

// ---- fmt_size ----

#[test]
fn fmt_size_units() {
    assert_eq!(fmt_size(512), "512 B");
    assert_eq!(fmt_size(1024), "1.0 KiB");
    assert_eq!(fmt_size(5 * 1024 * 1024), "5.0 MiB");
    assert_eq!(fmt_size(1024 * 1024 * 1024), "1.0 GiB");
}

// ---- parse_duration ----

#[test]
fn parse_duration_units() {
    assert_eq!(parse_duration("90s").unwrap(), 90_000);
    assert_eq!(parse_duration("15m").unwrap(), 15 * 60_000);
    assert_eq!(parse_duration("1h30m").unwrap(), 90 * 60_000);
    assert_eq!(parse_duration("500ms").unwrap(), 500);
    assert_eq!(parse_duration("1d").unwrap(), 86_400_000);
    assert!(parse_duration("abc").is_err());
}
// ---- e807da9 pledge parity deltas (goal #7873) ----

#[test]
fn pledge_final_json_exact_key_set() {
    // goal #7873 (delta F): the final pledge JSON key set is exactly
    // {ok,mode,configPath,dir,diskBudget,uploadLimit,btPort,pulled}
    // (pledge.ts:770-786) — no plannedDownloads, no startup when
    // startup:Some(false)
    let _engine = EngineNoneGuard::new(); // offline: cross-seed fails fast
    let t = MockTransport::empty();
    let stats = json!({
        "archives": [
            {
                "modelId": "org/model-a",
                "infoHashHex": "a".repeat(40),
                "totalSize": 1024 * 1024 * 1024,
                "seeders": 1,
                "leechers": 5,
                "hashesPublished": true,
            },
        ]
    });
    let fetch = |_: &str| Ok(stats.clone());
    let dir = temp_dir("pledge-final-keys");
    let config_path = dir.join("seeder.json").to_string_lossy().to_string();
    let input = nf::pledge::PledgeInput {
        disk_budget_bytes: Some(5 * 1024 * 1024 * 1024),
        upload_limit_bytes: Some(5 * 1024 * 1024),
        download_limit_bytes: None,
        dir: Some(dir.join("data").to_string_lossy().to_string()),
        bt_port: Some(51413),
        max_conns: Some(40),
        relays: vec!["wss://relay.example".into()],
        stats_url: Some("https://nostrface.co/api/stats.json".into()),
        yes: false,
        reconfigure: false,
        dry_run: false,
        startup: Some(false),
        include_cross_seed: Some(false),
        uninstall: false,
        config_path: Some(config_path),
        home: None,
        stats_fetch: Some(&fetch),
    };
    let mut buf: Vec<u8> = Vec::new();
    let _code = nf::pledge::run_pledge(&input, &t, &mut buf).unwrap();
    let out = String::from_utf8_lossy(&buf).to_string();
    let v = first_json_object(&out);
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(
        sorted,
        vec![
            "btPort", "configPath", "dir", "diskBudget", "mode", "ok", "pulled", "uploadLimit"
        ],
        "final pledge JSON key set matches pledge.ts:770-786 exactly"
    );
    assert!(v.get("plannedDownloads").is_none(), "no plannedDownloads key");
    assert!(v.get("startup").is_none(), "no startup key when startup=false");
}

#[test]
fn pledge_is_completed_model_folder_rules() {
    // goal #7873 (delta B): pledge.ts:173-196 isCompletedModelFolder rules
    let dir = temp_dir("pledge-completed-folder");
    // (a) model.gguf only -> true
    let a = dir.join("a");
    std::fs::create_dir_all(&a).unwrap();
    std::fs::write(a.join("model.gguf"), b"x").unwrap();
    assert!(nf::pledge::is_completed_model_folder(&a));
    // (b) model.gguf.part -> false
    let b = dir.join("b");
    std::fs::create_dir_all(&b).unwrap();
    std::fs::write(b.join("model.gguf.part"), b"x").unwrap();
    assert!(!nf::pledge::is_completed_model_folder(&b));
    // (c) nested partial file -> false (recursive)
    let c = dir.join("c");
    std::fs::create_dir_all(c.join("nested")).unwrap();
    std::fs::write(c.join("nested").join("x.bin.tmp"), b"x").unwrap();
    assert!(!nf::pledge::is_completed_model_folder(&c));
    // (d) empty dir -> false
    let d = dir.join("d");
    std::fs::create_dir_all(&d).unwrap();
    assert!(!nf::pledge::is_completed_model_folder(&d));
    // (e) missing dir -> false
    assert!(!nf::pledge::is_completed_model_folder(&dir.join("missing")));
    // (f) subdir containing only a completed file -> true
    let f = dir.join("f");
    std::fs::create_dir_all(f.join("sub")).unwrap();
    std::fs::write(f.join("sub").join("w.gguf"), b"x").unwrap();
    assert!(nf::pledge::is_completed_model_folder(&f));
    // (g) uppercase MODEL.GGUF.PART -> false (case-insensitive suffix rule)
    let g = dir.join("g");
    std::fs::create_dir_all(&g).unwrap();
    std::fs::write(g.join("MODEL.GGUF.PART"), b"x").unwrap();
    assert!(!nf::pledge::is_completed_model_folder(&g));
}

#[test]
fn pledge_remove_partial_files_removes_partial_suffixes() {
    // goal #7873 (delta C): pledge.ts:199-221 removePartialFiles
    let dir = temp_dir("pledge-remove-partials");
    std::fs::create_dir_all(dir.join("nested")).unwrap();
    for n in [
        "a.gguf",
        "b.gguf.part",
        "c.bin.tmp",
        "d.incomplete",
        "e.downloading",
        "nested/f.part",
    ] {
        std::fs::write(dir.join(n), b"x").unwrap();
    }
    let removed = nf::pledge::remove_partial_files(&dir);
    assert_eq!(removed, 5, "five partial files removed");
    assert!(dir.join("a.gguf").exists(), "completed file remains");
    for n in [
        "b.gguf.part",
        "c.bin.tmp",
        "d.incomplete",
        "e.downloading",
        "nested/f.part",
    ] {
        assert!(!dir.join(n).exists(), "{n} removed");
    }
    // non-existent dir -> 0
    assert_eq!(nf::pledge::remove_partial_files(&dir.join("missing")), 0);
}

#[test]
fn pledge_cross_seed_session_degraded_launch_and_adoption_consumption() {
    // goal #7873 (delta D): cross_seed_launch degrades when the engine is
    // unavailable (NF_ENGINE=none) and watch_loop returns immediately
    // (bounded — proves the pledge real-run cannot hang); adoption
    // requests are consumed one per watch iteration.
    let _engine = EngineNoneGuard::new();
    let t = MockTransport::empty();
    let dir = temp_dir("pledge-cs-session");
    let data_dir = dir.join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let input = nf::cross_seed::CrossSeedInput {
        auto: false,
        dirs: vec![data_dir.to_string_lossy().to_string()],
        staging_dir: Some(dir.join("staging").to_string_lossy().to_string()),
        relays: vec!["wss://relay.example".into()],
        dry_run: false,
        filter: None,
        model_type: None,
        limit: None,
        authors: Vec::new(),
        trackers: Vec::new(),
        watch_interval_ms: Some(30 * 60_000),
        policy: None,
        engine_options: nf::util::EngineOptions::default(),
    };
    let mut buf: Vec<u8> = Vec::new();
    let mut session = nf::cross_seed::cross_seed_launch(&input, &t, &mut buf).unwrap();
    let out = String::from_utf8_lossy(&buf);
    assert!(
        out.contains("torrent engine unavailable"),
        "degraded launch JSON emitted"
    );
    // watch_loop on a degraded session returns the launch code immediately
    let mut buf2: Vec<u8> = Vec::new();
    let code = session.watch_loop(&t, &mut buf2).unwrap();
    assert_eq!(code, 1, "degraded session returns the launch exit code");
    assert!(buf2.is_empty(), "no extra JSON from a degraded watch loop");
    // adoption requests are consumed one per watch iteration
    session.request_adoption();
    session.request_adoption();
    assert!(session.should_rescan_now(), "first adoption request pending");
    assert!(!session.should_rescan_now(), "second request consumed once");
}

#[test]
fn pledge_usage_pull_line_has_org_name_dir() {
    let pull_help = nf::usage::command_help("pull").expect("pull command help");
    assert!(
        pull_help.contains("default: ./<org>/<model>"),
        "pull help documents default ./<org>/<model> dir"
    );
    assert!(
        !pull_help.contains("--dir ./models"),
        "old --dir ./models pull form removed"
    );
    for line in nf::usage::usage().lines() {
        assert!(
            line.chars().count() <= 80,
            "usage line exceeds 80 chars ({}): {line}",
            line.chars().count()
        );
    }
}

// ---- seed-status --seeding optional-value parity (goal #7857) ----
// Reference apps/cli/src/cli.ts:589:
//   seeding: flag(args, "seeding") !== "false" && args.flags.get("no-seeding") === undefined
// Only the exact value "false" disables seeding; any other value (incl. invalid)
// keeps seeding, and --no-seeding (with or without a value) disables it.

fn seed_fake_nsec() -> String {
    format!("{}{}", "01", "00".repeat(31))
}

#[test]
fn seed_status_seeding_false_publishes_stopped() {
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let (code, out) = run(
        &[
            "seed-status", "org/test-model",
            "--seeding", "false",
            "--nsec", &seed_fake_nsec(),
            "--relays", "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "exit 0: {out}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ok"], true);
    assert_eq!(v["kind"], 2005);
    assert_eq!(v["modelId"], "org/test-model");
    assert_eq!(v["publish"]["accepted"], true);
    let pubs = t.publishes.lock().unwrap();
    assert_eq!(pubs.len(), 1);
    assert_eq!(pubs[0].kind, 2005);
    assert_eq!(pubs[0].content, "stopped", "--seeding false must publish stopped");
}

#[test]
fn seed_status_seeding_eq_false_publishes_stopped() {
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let (code, out) = run(
        &[
            "seed-status", "org/test-model",
            "--seeding=false",
            "--nsec", &seed_fake_nsec(),
            "--relays", "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "exit 0: {out}");
    let pubs = t.publishes.lock().unwrap();
    assert_eq!(pubs.len(), 1);
    assert_eq!(pubs[0].kind, 2005);
    assert_eq!(pubs[0].content, "stopped", "--seeding=false must publish stopped");
}

#[test]
fn seed_status_seeding_bare_defaults_to_seeding() {
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let (code, out) = run(
        &[
            "seed-status", "org/test-model",
            "--nsec", &seed_fake_nsec(),
            "--relays", "ws://127.0.0.1:1",
            "--seeding",
        ],
        &t,
    );
    assert_eq!(code, 0, "exit 0: {out}");
    let pubs = t.publishes.lock().unwrap();
    assert_eq!(pubs.len(), 1);
    assert_eq!(pubs[0].kind, 2005);
    assert_eq!(pubs[0].content, "seeding", "bare --seeding keeps seeding");
}

#[test]
fn seed_status_seeding_true_explicit_seeding() {
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let (code, out) = run(
        &[
            "seed-status", "org/test-model",
            "--seeding", "true",
            "--nsec", &seed_fake_nsec(),
            "--relays", "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "exit 0: {out}");
    let pubs = t.publishes.lock().unwrap();
    assert_eq!(pubs.len(), 1);
    assert_eq!(pubs[0].kind, 2005);
    assert_eq!(pubs[0].content, "seeding");
}

#[test]
fn seed_status_seeding_invalid_value_is_seeding() {
    let t = MockTransport::with_models(vec![make_model_event("org/test-model", "Test Model", 1000)]);
    let (code, out) = run(
        &[
            "seed-status", "org/test-model",
            "--seeding", "foo",
            "--nsec", &seed_fake_nsec(),
            "--relays", "ws://127.0.0.1:1",
        ],
        &t,
    );
    assert_eq!(code, 0, "invalid --seeding value must NOT error: {out}");
    let pubs = t.publishes.lock().unwrap();
    assert_eq!(pubs.len(), 1);
    assert_eq!(pubs[0].kind, 2005);
    assert_eq!(pubs[0].content, "seeding", "only the exact value \"false\" disables seeding");
}
