//! nf CLI dispatcher — parity of apps/cli/src/cli.ts `main()`.
//! Every command prints JSON to stdout; any thrown error becomes
//! `{"ok": false, "error": "<message>"}` on stdout + message on stderr + exit 1.

use std::io::{self, Write};

use serde_json::{json, Value};

use crate::args::{flag, flag_all, has_flag, has_flag_entry, parse_args, relay_list};
use crate::relay::{PoolTransport, RelayTransport};
use crate::usage::{command_help, usage};
use crate::util::{
    duration_flag, engine_options, env_relays, seed_policy, trusted_authors, write_json_compact,
};

#[derive(Debug)]
pub struct CliError(pub String);

pub type Res<T> = Result<T, CliError>;

impl From<String> for CliError {
    fn from(s: String) -> Self {
        CliError(s)
    }
}
impl From<&str> for CliError {
    fn from(s: &str) -> Self {
        CliError(s.to_string())
    }
}
impl From<io::Error> for CliError {
    fn from(e: io::Error) -> Self {
        CliError(e.to_string())
    }
}

/// Entry point: run the CLI and return the process exit code.
pub fn run(argv: Vec<String>) -> i32 {
    let mut out = io::stdout();
    match dispatch(&argv, &PoolTransport, &mut out) {
        Ok(code) => code,
        Err(e) => {
            write_json_compact(&mut out, &json!({"ok": false, "error": e.0}));
            let _ = out.flush();
            eprintln!("{}", e.0);
            1
        }
    }
}

pub fn dispatch(argv: &[String], transport: &dyn RelayTransport, out: &mut dyn Write) -> Res<i32> {
    let cmd: Option<&String> = argv.first();
    let rest = if argv.len() > 1 { &argv[1..] } else { &[] };
    let args = parse_args(rest);
    if let Some(np) = flag(&args, "nostr-proxy") {
        let trimmed = np.trim();
        if !trimmed.is_empty() {
            nf_core::relay::set_nostr_proxy_override(Some(trimmed));
        }
    }

    // Global and per-command help interception before subcommand dispatch.
    if cmd.is_none() || matches!(cmd.unwrap().as_str(), "--help" | "-h") {
        let _ = writeln!(out, "{}", usage());
        return Ok(0);
    }
    if cmd.unwrap().as_str() == "help" {
        if let Some(sub) = args.positional.first().and_then(|s| command_help(s)) {
            let _ = writeln!(out, "{sub}");
        } else {
            let _ = writeln!(out, "{}", usage());
        }
        return Ok(0);
    }
    if has_flag(&args, "help") || args.positional.iter().any(|p| p == "-h") {
        if let Some(h) = command_help(cmd.unwrap().as_str()) {
            let _ = writeln!(out, "{h}");
        } else {
            let _ = writeln!(out, "{}", usage());
        }
        return Ok(0);
    }

    match cmd.unwrap().as_str() {
        "version" | "--version" | "-V" => crate::update::run_version(out),
        "upgrade" | "update" => {
            let res = crate::update::upgrade(crate::update::UpgradeOptions {
                current_version: crate::update::VERSION.to_string(),
                target_version: flag(&args, "version"),
                force: has_flag(&args, "force"),
                check_only: has_flag(&args, "check"),
                exec_path: None,
                releases_url: None,
                download_base: None,
            })?;
            crate::util::write_json_pretty(out, &res);
            Ok(0)
        }
        "login" => crate::key::run_login(&args, out),
        "key" => crate::key::run_key(&args, out),
        "claim" => crate::claim::run_claim(&args, out),
        "profile" => crate::profile::run_profile(&args, transport, out),
        "publish" => crate::publish::run_publish(&args, transport, out),
        "search" => {
            let query = match args.positional.first() {
                Some(q) => q.clone(),
                None => return Err(usage().into()),
            };
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            crate::search::run_search_with_args(&query, Some(&args), &effective, transport, out)
        }
        "info" => {
            let model_id = match args.positional.first() {
                Some(m) => m.clone(),
                None => return Err(usage().into()),
            };
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            crate::search::run_info_with_args(&model_id, Some(&args), &effective, transport, out)
        }
        "revisions" => {
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            crate::hf_fallback::run_revisions(&args, &effective, transport, out)
        }
        "verify" => {
            let event_file = match flag(&args, "event-file") {
                Some(f) => f,
                None => return Err("verify: --event-file ev.json is required".into()),
            };
            let dir = flag(&args, "dir").unwrap_or_else(|| ".".to_string());
            crate::verify::run_verify(&event_file, &dir, out)
        }
        "pull" | "download" => {
            let model_id = match args.positional.first() {
                Some(m) => m.clone(),
                None => return Err(usage().into()),
            };
            let dir = flag(&args, "dir").unwrap_or_else(|| {
                let clean = model_id
                    .trim()
                    .trim_matches('/')
                    .strip_prefix("datasets/")
                    .or_else(|| model_id.trim().trim_matches('/').strip_prefix("models/"))
                    .unwrap_or_else(|| model_id.trim().trim_matches('/'));
                let parts: Vec<&str> = clean.split('/').filter(|s| !s.is_empty() && *s != "." && *s != "..").collect();
                if parts.len() == 2 && !clean.starts_with("http://") && !clean.starts_with("https://") {
                    format!("./{}/{}", parts[0], parts[1])
                } else {
                    ".".to_string()
                }
            });
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            crate::download::run_download_with_opts(
                &DownloadInput {
                    model_id,
                    dir,
                    relays: effective,
                    revision: flag(&args, "revision").or_else(|| flag(&args, "rev")),
                    slice: flag(&args, "slice"),
                    slice_target_bytes: None,
                    authors: trusted_authors(&args),
                    p2p: !has_flag(&args, "no-p2p"),
                    no_default_trackers: has_flag(&args, "no-default-trackers"),
                    peer_timeout_ms: duration_flag(&args, "peer-timeout")?,
                    stall_timeout_ms: duration_flag(&args, "stall-timeout")?,
                    trackers: flag_all(&args, "tracker"),
                    seed: seed_policy(&args, false)?,
                    engine_options: engine_options(&args)?,
                },
                crate::download::DownloadExtraOptions {
                    args: Some(&args),
                    no_upstream: has_flag(&args, "no-upstream"),
                    hf_mirrors: crate::hf_fallback::resolve_hf_mirrors(Some(&args)),
                    publish: has_flag(&args, "publish"),
                    nsec: flag(&args, "nsec"),
                    on_published: None,
                },
                transport,
                out,
            )
        }
        "run" => {
            let target = match args.positional.first() {
                Some(t) => t.clone(),
                None => {
                    return Err(
                        "run: usage: nf run <org/name|infohash> [--runtime auto|llama-server|llama-cli|mlx-lm|vllm|ollama] [--file quant.gguf] [--port 8080] [--chat] [--dry-run]".into(),
                    )
                }
            };
            let rt = flag(&args, "runtime").unwrap_or_else(|| "auto".to_string());
            let valid_rts = ["auto", "llama-server", "llama-cli", "mlx-lm", "vllm", "ollama"];
            if !valid_rts.contains(&rt.as_str()) {
                return Err(format!(
                    "run: invalid --runtime \"{rt}\" (expected auto|llama-server|llama-cli|mlx-lm|vllm|ollama)"
                )
                .into());
            }
            let port = match flag(&args, "port") {
                Some(p) => {
                    let n = p
                        .trim()
                        .parse::<i64>()
                        .map_err(|_| "run: --port must be an integer between 1 and 65535".to_string())?;
                    if n <= 0 || n > 65535 {
                        return Err("run: --port must be an integer between 1 and 65535".into());
                    }
                    Some(n as u32)
                }
                None => None,
            };
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            crate::download::run_model_with_args(
                &crate::download::RunInput {
                    target,
                    dir: flag(&args, "dir"),
                    relays: effective,
                    revision: flag(&args, "revision").or_else(|| flag(&args, "rev")),
                    authors: trusted_authors(&args),
                    runtime: rt,
                    file: flag(&args, "file"),
                    host: flag(&args, "host"),
                    port,
                    chat: has_flag(&args, "chat"),
                    dry_run: has_flag(&args, "dry-run"),
                    no_p2p: has_flag(&args, "no-p2p"),
                    trackers: flag_all(&args, "tracker"),
                    peer_timeout_ms: duration_flag(&args, "peer-timeout")?,
                    stall_timeout_ms: duration_flag(&args, "stall-timeout")?,
                    extra_args: args.extra.clone(),
                    engine_options: engine_options(&args)?,
                },
                Some(&args),
                transport,
                out,
            )
        }
        "seed" => {
            let dir = match args.positional.first() {
                Some(d) => d.clone(),
                None => return Err("seed: usage: ow seed <dir> --id <org/name>".into()),
            };
            let model_id = match flag(&args, "id") {
                Some(m) => m,
                None => return Err("seed: usage: ow seed <dir> --id <org/name>".into()),
            };
            if let Some(pl) = flag(&args, "piece-length") {
                let n = pl
                    .trim()
                    .parse::<i64>()
                    .map_err(|_| "seed: --piece-length must be a power of two >= 16384".to_string())?;
                if n < 16384 || (n & (n - 1)) != 0 {
                    return Err("seed: --piece-length must be a power of two >= 16384".into());
                }
            }
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            crate::seed::run_seed_with_args(
                &crate::seed::SeedInput {
                    dir,
                    model_id,
                    relays: effective,
                    revision: flag(&args, "revision").or_else(|| flag(&args, "rev")),
                    authors: trusted_authors(&args),
                    torrent_path: flag(&args, "torrent"),
                    name: flag(&args, "name"),
                    piece_length: flag(&args, "piece-length").and_then(|p| p.parse::<u32>().ok()),
                    trackers: flag_all(&args, "tracker"),
                    policy: seed_policy(&args, true)?,
                    engine_options: engine_options(&args)?,
                },
                Some(&args),
                transport,
                out,
            )
        }
        "seed-hf-cache" => {
            let cache_dir = args
                .positional
                .first()
                .cloned()
                .or_else(|| flag(&args, "cache-dir"));
            if let Some(limit_str) = flag(&args, "limit") {
                let n = limit_str
                    .trim()
                    .parse::<i64>()
                    .map_err(|_| "seed-hf-cache: --limit must be a positive integer".to_string())?;
                if n <= 0 {
                    return Err("seed-hf-cache: --limit must be a positive integer".into());
                }
            }
            let type_flag = flag(&args, "type").or_else(|| {
                if has_flag(&args, "dataset") {
                    Some("dataset".to_string())
                } else {
                    None
                }
            });
            if let Some(t) = &type_flag {
                if t != "model" && t != "dataset" {
                    return Err("seed-hf-cache: --type must be model or dataset".into());
                }
            }
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            let publish = has_flag(&args, "publish");
            let dry_run = has_flag(&args, "dry-run");
            let nsec = if publish && !dry_run {
                Some(
                    crate::key::require_signing_key(&args, "seed-hf-cache: --publish", true)?
                        .nsec,
                )
            } else {
                crate::key::resolve_nsec(
                    flag(&args, "nsec").as_deref(),
                    flag(&args, "nsec-file").as_deref(),
                )
                .map_err(|e| format!("seed-hf-cache: {e}"))?
                .map(|k| k.nsec)
            };
            crate::seed_hf_cache::run_seed_hf_cache(
                &crate::seed_hf_cache::SeedHfCacheInput {
                    cache_dir,
                    relays: effective,
                    publish,
                    nsec,
                    dry_run,
                    filter: flag(&args, "filter"),
                    model_type: type_flag,
                    limit: flag(&args, "limit").and_then(|l| l.parse::<u64>().ok()),
                    authors: trusted_authors(&args),
                    trackers: flag_all(&args, "tracker"),
                    no_default_trackers: has_flag(&args, "no-default-trackers"),
                    policy: seed_policy(&args, true)?,
                    engine_options: engine_options(&args)?,
                },
                transport,
                out,
            )
        }
        "pledge" | "auto-seed" => {
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            let disk_raw = flag(&args, "disk").or_else(|| std::env::var("NF_DISK_BUDGET").ok());
            let disk_budget_bytes = match disk_raw {
                Some(r) => Some(crate::pledge::parse_disk_size(&r)?),
                None => None,
            };
            // Parity with the TS pledge path: "true" is not special-cased —
            // parseByteRate rejects it with `invalid rate "true"` (TS
            // cli.ts only special-cases "true" in engineOptions, not pledge).
            let up_raw = flag(&args, "upload-limit").or_else(|| std::env::var("NF_UPLOAD_LIMIT").ok());
            let upload_limit_bytes = match up_raw {
                Some(r) => Some(crate::util::parse_byte_rate(&r, "upload-limit")?),
                None => None,
            };
            let down_raw =
                flag(&args, "download-limit").or_else(|| std::env::var("NF_DOWNLOAD_LIMIT").ok());
            let download_limit_bytes = match down_raw {
                Some(r) => Some(crate::util::parse_byte_rate(&r, "download-limit")?),
                None => None,
            };
            let bt_port = match flag(&args, "bt-port") {
                Some(raw) => {
                    let p = raw
                        .trim()
                        .parse::<i64>()
                        .map_err(|_| "pledge: --bt-port must be an integer between 1 and 65535".to_string())?;
                    if p <= 0 || p > 65535 {
                        return Err("pledge: --bt-port must be an integer between 1 and 65535".into());
                    }
                    Some(p as u32)
                }
                None => None,
            };
            let max_conns = match flag(&args, "max-conns") {
                Some(raw) => {
                    let c = raw
                        .trim()
                        .parse::<i64>()
                        .map_err(|_| "pledge: --max-conns must be an integer between 1 and 500".to_string())?;
                    if c < 1 || c > 500 {
                        return Err("pledge: --max-conns must be an integer between 1 and 500".into());
                    }
                    Some(c as u32)
                }
                None => None,
            };
            let startup = if has_flag(&args, "no-startup") {
                Some(false)
            } else if has_flag(&args, "startup") {
                Some(true)
            } else {
                None
            };
            crate::pledge::run_pledge(
                &crate::pledge::PledgeInput {
                    disk_budget_bytes,
                    upload_limit_bytes,
                    download_limit_bytes,
                    dir: flag(&args, "dir"),
                    bt_port,
                    max_conns,
                    relays: effective,
                    stats_url: flag(&args, "stats-url"),
                    yes: has_flag(&args, "yes"),
                    reconfigure: has_flag(&args, "reconfigure"),
                    dry_run: has_flag(&args, "dry-run"),
                    startup,
                    include_cross_seed: if has_flag(&args, "no-cross-seed") {
                        Some(false)
                    } else {
                        None
                    },
                    uninstall: has_flag(&args, "uninstall"),
                    config_path: None,
                    home: None,
                    stats_fetch: None,
                },
                transport,
                out,
            )
        }
        "cross-seed" => {
            let mut dirs: Vec<String> = args.positional.clone();
            dirs.extend(flag_all(&args, "dir"));
            let type_flag = flag(&args, "type").or_else(|| {
                if has_flag(&args, "dataset") {
                    Some("dataset".to_string())
                } else {
                    None
                }
            });
            if let Some(t) = &type_flag {
                if t != "model" && t != "dataset" {
                    return Err("cross-seed: --type must be model or dataset".into());
                }
            }
            if let Some(limit_str) = flag(&args, "limit") {
                let n = limit_str
                    .trim()
                    .parse::<i64>()
                    .map_err(|_| "cross-seed: --limit must be a positive integer".to_string())?;
                if n <= 0 {
                    return Err("cross-seed: --limit must be a positive integer".into());
                }
            }
            let mut watch_interval_ms = duration_flag(&args, "watch")?;
            if watch_interval_ms.is_none() && has_flag(&args, "daemon") {
                watch_interval_ms = Some(30 * 60 * 1000);
            }
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            crate::cross_seed::run_cross_seed(
                &crate::cross_seed::CrossSeedInput {
                    auto: has_flag(&args, "auto"),
                    dirs,
                    staging_dir: flag(&args, "staging-dir"),
                    relays: effective,
                    dry_run: has_flag(&args, "dry-run"),
                    filter: flag(&args, "filter"),
                    model_type: type_flag,
                    limit: flag(&args, "limit").and_then(|l| l.parse::<u64>().ok()),
                    authors: trusted_authors(&args),
                    trackers: flag_all(&args, "tracker"),
                    watch_interval_ms,
                    policy: seed_policy(&args, true)?,
                    engine_options: engine_options(&args)?,
                },
                transport,
                out,
            )
        }
        "scrape" => {
            let all = has_flag(&args, "all");
            let model_id = args.positional.first().cloned();
            if !all && model_id.is_none() {
                return Err("scrape: usage: ow scrape <org/name> | --all".into());
            }
            let publish = has_flag(&args, "publish");
            let nsec = if publish {
                Some(crate::key::require_signing_key(&args, "scrape: --publish", true)?.nsec)
            } else {
                None
            };
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            crate::scrape::run_scrape(
                &crate::scrape::ScrapeInput {
                    model_id,
                    all,
                    relays: effective,
                    revision: flag(&args, "revision"),
                    authors: trusted_authors(&args),
                    trackers: flag_all(&args, "tracker"),
                    no_default_trackers: has_flag(&args, "no-default-trackers"),
                    timeout_ms: duration_flag(&args, "timeout")?,
                    publish,
                    nsec,
                },
                transport,
                out,
            )
        }
        "import" => {
            let source = args.positional.first().map(|s| s.as_str());
            if source != Some("openface") && source != Some("pirateface") && source != Some("6529") {
                return Err(
                    "import: usage: nf import <openface|pirateface|6529> [org/name ...] [--limit N] [--type model|dataset] [--min-seeders N] [--with-health] [--scrape] [--dry-run] [--relays ws://...] [--nsec ...]".into(),
                );
            }
            let type_flag = flag(&args, "type").or_else(|| {
                if has_flag(&args, "dataset") {
                    Some("dataset".to_string())
                } else {
                    None
                }
            });
            if let Some(t) = &type_flag {
                if t != "model" && t != "dataset" {
                    return Err("import: --type must be model or dataset".into());
                }
            }
            let limit_flag = flag(&args, "limit").or_else(|| flag(&args, "top"));
            if let Some(l) = &limit_flag {
                let n = l
                    .trim()
                    .parse::<i64>()
                    .map_err(|_| "import: --limit must be a positive integer".to_string())?;
                if n <= 0 {
                    return Err("import: --limit must be a positive integer".into());
                }
            }
            if let Some(m) = flag(&args, "min-seeders") {
                let n = m
                    .trim()
                    .parse::<i64>()
                    .map_err(|_| "import: --min-seeders must be a non-negative integer".to_string())?;
                if n < 0 {
                    return Err("import: --min-seeders must be a non-negative integer".into());
                }
            }
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            let dry_run = has_flag(&args, "dry-run");
            let nsec = if !dry_run {
                let cmd_label = if source == Some("6529") {
                    "import 6529"
                } else {
                    "import"
                };
                Some(crate::key::require_signing_key(&args, cmd_label, true)?.nsec)
            } else {
                None
            };
            crate::import::run_import(
                &crate::import::ImportInput {
                    source: source.unwrap_or("openface").to_string(),
                    repos: args.positional.iter().skip(1).cloned().collect(),
                    limit: limit_flag.and_then(|l| l.parse::<u64>().ok()),
                    model_type: type_flag,
                    min_seeders: flag(&args, "min-seeders").and_then(|m| m.parse::<u64>().ok()),
                    with_health: has_flag(&args, "with-health"),
                    scrape: has_flag(&args, "scrape"),
                    scrape_timeout_ms: duration_flag(&args, "timeout")?,
                    dry_run,
                    force: has_flag(&args, "force"),
                    file: flag(&args, "file"),
                    url: flag(&args, "url"),
                    relays: effective,
                    nsec,
                },
                transport,
                out,
            )
        }
        "hf-import" => {
            crate::hf_import::run_hf_import(&args, out, std::env::var("NF_HF_FIXTURE").ok().as_deref())
        }
        "patch" => crate::patch::run_patch(&args, transport, out),
        "comment" => {
            let model_id = match args.positional.first() {
                Some(m) => m.clone(),
                None => return Err(usage().into()),
            };
            let key = crate::key::require_signing_key(&args, "comment", true)?;
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            crate::social::run_comment(&model_id, &effective, &key.nsec, flag(&args, "content").as_deref(), transport, out)
        }
        "seed-status" => {
            let model_id = match args.positional.first() {
                Some(m) => m.clone(),
                None => return Err(usage().into()),
            };
            let key = crate::key::require_signing_key(&args, "seed-status", true)?;
            let seeding = flag(&args, "seeding").as_deref() != Some("false")
                && !has_flag_entry(&args, "no-seeding");
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            let slices = flag_all(&args, "slice");
            crate::social::run_seed_status(&model_id, &effective, &key.nsec, seeding, &slices, flag(&args, "content").as_deref(), transport, out)
        }
        "report" => {
            let model_id = match args.positional.first() {
                Some(m) => m.clone(),
                None => return Err(usage().into()),
            };
            let report_type = flag(&args, "type").unwrap_or_default();
            let valid = ["spam", "scam", "mislabeled", "malware", "other"];
            if !valid.contains(&report_type.to_lowercase().as_str()) {
                return Err(format!(
                    "report: --type must be one of spam|scam|mislabeled|malware|other (got \"{}\")",
                    report_type
                )
                .into());
            }
            let key = crate::key::require_signing_key(&args, "report", true)?;
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            crate::social::run_report(&model_id, &effective, &key.nsec, &report_type, flag(&args, "content").as_deref(), transport, out)
        }
        "torznab" => {
            let port: i64 = flag(&args, "port")
                .unwrap_or_else(|| "9117".to_string())
                .trim()
                .parse()
                .map_err(|_| "torznab: --port must be an integer 1-65535".to_string())?;
            if port < 1 || port > 65535 {
                return Err("torznab: --port must be an integer 1-65535".into());
            }
            let relays = relay_list(&args);
            let effective = if !relays.is_empty() { relays } else { env_relays() };
            if effective.is_empty() {
                return Err("torznab: --relay ws://a or --relays a,b is required".into());
            }
            let json_mode = has_flag_entry(&args, "json");
            let host = flag(&args, "host").unwrap_or_else(|| "127.0.0.1".to_string());
            crate::torznab::run_torznab(&host, port as u16, &effective, json_mode, transport, out)
        }
        "ui" => {
            let port: i64 = flag(&args, "port")
                .unwrap_or_else(|| crate::hf_proxy::DEFAULT_HF_PROXY_PORT.to_string())
                .trim()
                .parse()
                .map_err(|_| "ui: --port must be an integer 0-65535".to_string())?;
            if !(0..=65535).contains(&port) {
                return Err("ui: --port must be an integer 0-65535".into());
            }
            let effective = crate::ui::resolve_ui_relays(&args);
            let host = flag(&args, "host").unwrap_or_else(|| "127.0.0.1".to_string());
            let cache_dir = flag(&args, "cache-dir")
                .or_else(|| flag(&args, "dir"))
                .map(std::path::PathBuf::from);
            let upstream_base = crate::hf_fallback::resolve_upstream_endpoint(Some(&args));
            let eng_opts = engine_options(&args)?;
            let peer_timeout_ms = duration_flag(&args, "peer-timeout")?.unwrap_or(10_000);
            let stall_timeout_ms = duration_flag(&args, "stall-timeout")?.unwrap_or(30_000);
            let local_relay_autostart = if has_flag(&args, "local-relay")
                || has_flag(&args, "local-relay-lan")
                || flag(&args, "local-relay-port").is_some()
            {
                let lr_port: u16 = flag(&args, "local-relay-port")
                    .unwrap_or_else(|| crate::ui::DEFAULT_LOCAL_RELAY_PORT.to_string())
                    .trim()
                    .parse()
                    .map_err(|_| "ui: --local-relay-port must be 1-65535".to_string())?;
                Some((lr_port, has_flag(&args, "local-relay-lan")))
            } else {
                None
            };
            crate::hf_proxy::run_hf_proxy_server(
                crate::hf_proxy::HfProxyOptions {
                    host,
                    port: port as u16,
                    relays: effective,
                    cache_dir,
                    authors: trusted_authors(&args),
                    p2p: !has_flag(&args, "no-p2p"),
                    peer_timeout_ms,
                    stall_timeout_ms,
                    upstream_fallback: !crate::hf_fallback::is_upstream_disabled(Some(&args)),
                    upstream_base,
                    cache_ttl_ms: 30_000,
                    ui_enabled: true,
                    open_browser: !has_flag(&args, "no-open"),
                    local_relay_autostart,
                    engine_options: eng_opts,
                },
                transport,
                out,
            )
        }
        "serve" | "hf-proxy" => {
            let port: i64 = flag(&args, "port")
                .unwrap_or_else(|| crate::hf_proxy::DEFAULT_HF_PROXY_PORT.to_string())
                .trim()
                .parse()
                .map_err(|_| "serve: --port must be an integer 0-65535".to_string())?;
            if !(0..=65535).contains(&port) {
                return Err("serve: --port must be an integer 0-65535".into());
            }
            let ui_enabled = has_flag(&args, "ui");
            let effective = if ui_enabled {
                crate::ui::resolve_ui_relays(&args)
            } else {
                let relays = relay_list(&args);
                if !relays.is_empty() { relays } else { env_relays() }
            };
            if effective.is_empty() {
                return Err("serve: --relay ws://a or --relays a,b is required".into());
            }
            let host = flag(&args, "host").unwrap_or_else(|| "127.0.0.1".to_string());
            let cache_dir = flag(&args, "cache-dir")
                .or_else(|| flag(&args, "dir"))
                .map(std::path::PathBuf::from);
            let upstream_base = crate::hf_fallback::resolve_upstream_endpoint(Some(&args));
            let eng_opts = engine_options(&args)?;
            let peer_timeout_ms = duration_flag(&args, "peer-timeout")?.unwrap_or(10_000);
            let stall_timeout_ms = duration_flag(&args, "stall-timeout")?.unwrap_or(30_000);
            let local_relay_autostart = if ui_enabled
                && (has_flag(&args, "local-relay")
                    || has_flag(&args, "local-relay-lan")
                    || flag(&args, "local-relay-port").is_some())
            {
                let lr_port: u16 = flag(&args, "local-relay-port")
                    .unwrap_or_else(|| crate::ui::DEFAULT_LOCAL_RELAY_PORT.to_string())
                    .trim()
                    .parse()
                    .map_err(|_| "serve: --local-relay-port must be 1-65535".to_string())?;
                Some((lr_port, has_flag(&args, "local-relay-lan")))
            } else {
                None
            };
            crate::hf_proxy::run_hf_proxy_server(
                crate::hf_proxy::HfProxyOptions {
                    host,
                    port: port as u16,
                    relays: effective,
                    cache_dir,
                    authors: trusted_authors(&args),
                    p2p: !has_flag(&args, "no-p2p"),
                    peer_timeout_ms,
                    stall_timeout_ms,
                    upstream_fallback: !crate::hf_fallback::is_upstream_disabled(Some(&args)),
                    upstream_base,
                    cache_ttl_ms: 30_000,
                    ui_enabled,
                    open_browser: false,
                    local_relay_autostart,
                    engine_options: eng_opts,
                },
                transport,
                out,
            )
        }
        "relay" => {
            let port: u16 = flag(&args, "port")
                .unwrap_or_else(|| crate::ui::DEFAULT_LOCAL_RELAY_PORT.to_string())
                .trim()
                .parse()
                .map_err(|_| "relay: --port must be an integer 0-65535".to_string())?;
            let host = flag(&args, "host").unwrap_or_else(|| "127.0.0.1".to_string());
            let data_path = flag(&args, "data")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| {
                    crate::pledge::default_data_dir(None)
                        .join("relay")
                        .join("events.db")
                });
            let do_sync = has_flag(&args, "sync");
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("relay runtime: {e}"))?;
            let handle = rt.block_on(nf_relay::start_relay(nf_relay::RelayConfig {
                host: host.clone(),
                port,
                data_path: Some(data_path.clone()),
                ..Default::default()
            }))?;
            if do_sync {
                eprintln!("[nf relay] mirroring public catalog from /snapshot.json…");
                let agent = ureq::Agent::new_with_config(
                    ureq::Agent::config_builder()
                        .timeout_global(Some(std::time::Duration::from_secs(60)))
                        .http_status_as_error(false)
                        .build(),
                );
                for def in crate::util::DEFAULT_CLI_RELAYS {
                    if let Some(http_base) = crate::relay::ws_to_http_base_url(def) {
                        let url = format!("{http_base}/snapshot.json");
                        if let Ok(mut resp) = agent
                            .get(&url)
                            .header("User-Agent", "nostrface-nf/0.8")
                            .call()
                        {
                            if (200..300).contains(&resp.status().as_u16()) {
                                if let Ok(text) = resp
                                    .body_mut()
                                    .with_config()
                                    .limit(192 * 1024 * 1024)
                                    .read_to_string()
                                {
                                    if let Ok(doc) = serde_json::from_str::<Value>(&text) {
                                        let mut evs = Vec::new();
                                        for k in ["models", "health"] {
                                            if let Some(arr) = doc.get(k).and_then(|v| v.as_array()) {
                                                for item in arr {
                                                    if let Ok(ev) = serde_json::from_value::<nf_core::Event>(item.clone()) {
                                                        evs.push(ev);
                                                    }
                                                }
                                            }
                                        }
                                        if let Ok((ins, _)) = handle.ingest_batch(&evs) {
                                            let (tot, arch) = handle.counts();
                                            eprintln!("[nf relay] mirrored +{ins} events ({arch} archives, {tot} total)");
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let (total_events, total_archives) = handle.counts();
            write_json_compact(
                out,
                &json!({
                    "ok": true,
                    "url": handle.url,
                    "host": host,
                    "port": handle.port,
                    "dbPath": data_path.to_string_lossy(),
                    "storedEvents": total_events,
                    "storedArchives": total_archives,
                }),
            );
            let _ = writeln!(out);
            let _ = out.flush();
            rt.block_on(async move {
                let _ = tokio::signal::ctrl_c().await;
                handle.close().await;
            });
            Ok(0)
        }
        _ => {
            let _ = writeln!(io::stderr(), "{}", usage());
            Ok(1)
        }
    }
}

/// download.ts input surface (cli.ts case "pull"/"download").
pub struct DownloadInput {
    pub model_id: String,
    pub dir: String,
    pub relays: Vec<String>,
    pub revision: Option<String>,
    pub slice: Option<String>,
    pub slice_target_bytes: Option<u64>,
    pub authors: Vec<String>,
    pub p2p: bool,
    pub no_default_trackers: bool,
    pub peer_timeout_ms: Option<u64>,
    pub stall_timeout_ms: Option<u64>,
    pub trackers: Vec<String>,
    pub seed: Option<crate::util::SeedPolicy>,
    pub engine_options: crate::util::EngineOptions,
}

/// Convenience for tests: dispatch with the default pool transport.
pub fn dispatch_default(argv: &[String]) -> Res<i32> {
    let mut out = io::stdout();
    dispatch(argv, &PoolTransport, &mut out)
}

/// Capture stdout into a string for tests.
pub fn capture(argv: &[String], transport: &dyn RelayTransport) -> (i32, String) {
    let mut buf: Vec<u8> = Vec::new();
    let code = dispatch(argv, transport, &mut buf).unwrap_or_else(|e| {
        write_json_compact(&mut buf, &json!({"ok": false, "error": e.0}));
        1
    });
    (code, String::from_utf8_lossy(&buf).to_string())
}

pub fn capture_default(argv: &[String]) -> (i32, String) {
    capture(argv, &PoolTransport)
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn resolve_relays(args: &crate::args::ParsedArgs) -> Vec<String> {
    let relays = relay_list(args);
    if !relays.is_empty() {
        relays
    } else {
        env_relays()
    }
}

pub fn json_null_if_none(v: Option<String>) -> Value {
    match v {
        Some(s) => json!(s),
        None => Value::Null,
    }
}