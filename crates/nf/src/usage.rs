//! Top-level CLI usage overview and per-command help text.

pub fn usage() -> String {
    [
        "NostrFace CLI (nf) — https://nostrface.co",
        "Uncensorable open-weight AI models via Nostr + BitTorrent v1/v2",
        "",
        "Usage:",
        "  nf <command> [args] [options]",
        "",
        "Download & Run:",
        "  pull <org/model>       Download a model or dataset (alias: download)",
        "  run <org/model>        Pull & launch with llama.cpp, MLX, vLLM, Ollama",
        "  ui                     Open local web UI and Hugging Face mirror",
        "  serve                  Start local HF_ENDPOINT proxy (alias: hf-proxy)",
        "",
        "Seed & Rescue:",
        "  pledge                 Auto-seed under-seeded models on a disk budget",
        "  seed <dir>             Seed a local model directory over BitTorrent",
        "  cross-seed             Find & seed local models matching the catalog",
        "  seed-hf-cache          Seed models from your local Hugging Face cache",
        "  seed-status <model>    Announce your seeding status for a model",
        "",
        "Discover & Verify:",
        "  search <query>         Search catalog models and datasets",
        "  info <org/model>       Show metadata, files, hashes, and swarm health",
        "  revisions <org/model>  List published revisions of a model or dataset",
        "  verify                 Verify downloaded files against a Nostr event",
        "",
        "Publish & Patch:",
        "  login                  Link browser Nostr key (or headless auto-gen)",
        "  key [subcmd]           Show, login, generate, import, or clear key",
        "  publish <dir>          Hash, create .torrent, and publish to Nostr",
        "  claim <org>            Create/load publisher key & HF verify snippet",
        "  profile                Configure Nostr identity, Zaps & Monero Xaps",
        "  patch <subcmd>         Inspect, list, publish, export, or apply patches",
        "  comment <model>        Post a review or comment on a model",
        "  report <model>         Report spam, malware, or mislabeled entries",
        "",
        "Operators & Tools:",
        "  relay                  Run a local SQLite-WAL NostrFace relay",
        "  import <source>        Import catalog entries (openface|pirateface|6529)",
        "  scrape                 Query BitTorrent trackers for swarm health",
        "  hf-import <org/name>   Fetch repo metadata & file hashes from HF",
        "  torznab                Run a Torznab indexer server at /api",
        "  upgrade                Verify SHA-256 and self-update nf binary",
        "  version                Print CLI version and build metadata",
        "",
        "Run `nf <command> --help` (or `nf help <command>`) for full flags and examples.",
    ]
    .join("\n")
}

/// Returns true when argv is a help invocation (before any `--` passthrough).
pub fn is_help_invocation(argv: &[String]) -> bool {
    if argv.is_empty() {
        return true;
    }
    if matches!(argv[0].as_str(), "help" | "--help" | "-h") {
        return true;
    }
    for tok in &argv[1..] {
        if tok == "--" {
            break;
        }
        if tok == "--help" || tok == "-h" || tok == "--help=true" {
            return true;
        }
    }
    false
}

/// Detailed per-command help for `nf <cmd> --help` and `nf help <cmd>`.
pub fn command_help(cmd: &str) -> Option<&'static str> {
    match cmd {
        "pull" | "download" => Some(
            "\
nf pull — Download a model or dataset (alias: download)

Usage:
  nf pull <org/model> [options]
  nf download <org/model> [options]

Options:
  --dir <path>             Output directory (default: ./<org>/<model>)
  --dataset                Pull a dataset instead of a model
  --slice <id>             Pull a single shard slice (e.g. s00)
  --revision, --rev <sha>  Pin a specific revision or commit SHA
  --publish                Publish catalog event after upstream fallback
  --nsec <nsec1...>        Nostr signing key (or NF_NSEC / saved nkey)
  --nsec-file <path>       Read Nostr signing key from file
  --no-upstream            Disable Hugging Face upstream fallback
  --hf-mirrors <urls>      Comma-separated Hugging Face mirror URLs
  --author <npub>          Restrict to trusted author (repeatable)
  --relay, --relays <url>  Nostr relay URL(s), comma-separated
  --no-p2p                 Disable BitTorrent; use web seeds only
  --no-dht                 Disable BitTorrent DHT
  --tracker <url>          Additional tracker URL (repeatable)
  --no-default-trackers    Omit built-in public trackers
  --peer-timeout <dur>     Peer discovery timeout (e.g. 15s)
  --stall-timeout <dur>    Transfer stall timeout (e.g. 60s)
  --upload-limit <rate>    Max upload rate (e.g. 10M, 500K)
  --download-limit <rate>  Max download rate (e.g. 50M)
  --bt-port <port>         BitTorrent listen port (default: 51413)
  --max-conns <n>          Max peer connections (1-500, default: 55)
  --seed                   Keep seeding after download completes
  --seed-ratio <n>         Stop seeding after share ratio N
  --seed-time <dur>        Stop seeding after duration (e.g. 1h)

Examples:
  nf pull bartowski/Llama-3.2-3B-Instruct-GGUF
  nf pull Qwen/Qwen2.5-7B-Instruct --dir ./qwen --seed --seed-ratio 2",
        ),
        "run" => Some(
            "\
nf run — Pull and launch a model with a local inference runtime

Usage:
  nf run <org/model|infohash> [options] [-- <runtime args>]

Options:
  --dir <path>             Local models cache directory
  --runtime <name>         auto|llama-server|llama-cli|mlx-lm|vllm|ollama
  --file <name>            Specific model file (e.g. Q4_K_M.gguf)
  --host <addr>            Bind address for server runtimes
  --port <port>            Listen port for server runtimes (e.g. 8080)
  --chat                   Start interactive chat mode
  --revision <sha>         Pin a specific revision or commit SHA
  --publish                Publish event on upstream fallback
  --no-upstream            Disable Hugging Face upstream fallback
  --no-p2p                 Disable BitTorrent; use web seeds only
  --dry-run                Print resolved command without launching
  --author <npub>          Restrict to trusted author (repeatable)
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf run bartowski/Llama-3.2-3B-Instruct-GGUF --chat
  nf run Qwen/Qwen2.5-7B-Instruct-GGUF --runtime llama-server --port 8080",
        ),
        "ui" => Some(
            "\
nf ui — Open local web UI and Hugging Face mirror

Usage:
  nf ui [options]

Options:
  --port <port>            Listen port (default: 8765, 0 for random)
  --host <addr>            Bind address (default: 127.0.0.1)
  --no-open                Do not open the browser automatically
  --local-relay            Start embedded SQLite-WAL relay (port 7284)
  --local-relay-port <p>   Embedded local relay port (default: 7284)
  --local-relay-lan        Bind local relay on 0.0.0.0 for LAN clients
  --cache-dir <path>       Directory for cached model files
  --no-p2p                 Disable BitTorrent; use web seeds/upstream
  --no-upstream            Disable Hugging Face upstream fallback
  --upstream <url>         Override upstream Hugging Face endpoint URL
  --author <npub>          Restrict to trusted author (repeatable)
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf ui
  nf ui --port 8765 --no-open --cache-dir ~/.cache/nostrface",
        ),
        "serve" | "hf-proxy" => Some(
            "\
nf serve — Start local HF_ENDPOINT proxy (alias: hf-proxy)

Usage:
  nf serve [options]
  nf hf-proxy [options]

Options:
  --port <port>            Listen port (default: 8765, 0 for random)
  --host <addr>            Bind address (default: 127.0.0.1)
  --ui                     Also serve the local web UI
  --cache-dir <path>       Directory for cached model files
  --no-p2p                 Disable BitTorrent; use web seeds/upstream
  --no-upstream            Disable Hugging Face upstream fallback
  --upstream <url>         Override upstream Hugging Face endpoint URL
  --peer-timeout <dur>     Peer discovery timeout (e.g. 10s)
  --stall-timeout <dur>    Transfer stall timeout (e.g. 30s)
  --author <npub>          Restrict to trusted author (repeatable)
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf serve --port 8765
  HF_ENDPOINT=http://127.0.0.1:8765 huggingface-cli download org/model",
        ),
        "pledge" | "auto-seed" => Some(
            "\
nf pledge — Auto-seed under-seeded models on a disk budget (alias: auto-seed)

Usage:
  nf pledge [options]

Options:
  --disk <size>            Disk budget (e.g. 50G, 200G, 1T)
  --upload-limit <rate>    Max upload rate (e.g. 5M, 10M)
  --download-limit <rate>  Max download rate (e.g. 20M)
  --dir <path>             Storage directory for pledged models
  --bt-port <port>         BitTorrent listen port (default: 51413)
  --max-conns <n>          Max peer connections (1-500, default: 40)
  --yes                    Skip interactive prompts
  --dry-run                Show planned rescue downloads without pulling
  --reconfigure            Re-run setup and overwrite saved config
  --startup                Install background startup service
  --no-startup             Skip background startup service
  --no-cross-seed          Skip cross-seeding local model directories
  --uninstall              Remove startup service and pledge config
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf pledge --disk 50G --upload-limit 5M --yes
  nf pledge --disk 100G --dry-run",
        ),
        "seed" => Some(
            "\
nf seed — Seed a local model directory over BitTorrent

Usage:
  nf seed <dir> --id <org/model> [options]

Options:
  --id <org/model>         Catalog model ID to seed (required)
  --publish                Publish Nostr event if not yet indexed
  --nsec <nsec1...>        Nostr signing key (or NF_NSEC / saved nkey)
  --nsec-file <path>       Read Nostr signing key from file
  --torrent <file>         Use an existing .torrent file
  --name <name>            Override torrent root name
  --piece-length <n>       Power-of-two piece length >= 16384
  --revision <sha>         Pin a specific revision or commit SHA
  --tracker <url>          Additional tracker URL (repeatable)
  --upload-limit <rate>    Max upload rate (e.g. 10M)
  --bt-port <port>         BitTorrent listen port (default: 51413)
  --max-conns <n>          Max peer connections (1-500, default: 55)
  --seed-ratio <n>         Stop seeding after share ratio N
  --seed-time <dur>        Stop seeding after duration (e.g. 1h)
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf seed ./models/qwen --id Qwen/Qwen2.5-7B-Instruct
  nf seed ./models/qwen --id Qwen/Qwen2.5-7B-Instruct --upload-limit 10M",
        ),
        "cross-seed" => Some(
            "\
nf cross-seed — Find and seed local models matching the catalog

Usage:
  nf cross-seed [dir ...] [options]

Options:
  --auto                   Auto-discover Ollama, LM Studio, HF, GGUF dirs
  --dir <path>             Directory to scan (repeatable)
  --staging-dir <path>     Hardlink/symlink staging directory
  --dry-run                Report matches without starting torrents
  --watch <dur>            Re-scan periodically (e.g. 30m, 1h)
  --daemon                 Run continuously with 30m re-scan interval
  --filter <substr>        Only match model IDs containing substring
  --type <kind>            Filter by model or dataset
  --limit <n>              Maximum number of matches to seed
  --upload-limit <rate>    Max upload rate (e.g. 10M)
  --bt-port <port>         BitTorrent listen port (default: 51413)
  --max-conns <n>          Max peer connections (1-500, default: 55)
  --seed-ratio <n>         Stop seeding after share ratio N
  --seed-time <dur>        Stop seeding after duration (e.g. 1h)
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf cross-seed --auto --dry-run
  nf cross-seed --auto --daemon --upload-limit 10M",
        ),
        "seed-hf-cache" => Some(
            "\
nf seed-hf-cache — Seed models from your local Hugging Face cache

Usage:
  nf seed-hf-cache [cacheDir] [options]

Options:
  --cache-dir <path>       Hugging Face hub cache path
  --publish                Publish missing catalog entries to Nostr
  --nsec <nsec1...>        Nostr signing key (or NF_NSEC / saved nkey)
  --nsec-file <path>       Read Nostr signing key from file
  --dry-run                Scan cache and report without seeding
  --filter <substr>        Only seed repos containing substring
  --type <kind>            Filter by model or dataset
  --limit <n>              Maximum number of repos to seed
  --upload-limit <rate>    Max upload rate (e.g. 10M)
  --bt-port <port>         BitTorrent listen port (default: 51413)
  --seed-ratio <n>         Stop seeding after share ratio N
  --seed-time <dur>        Stop seeding after duration (e.g. 1h)
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf seed-hf-cache --dry-run
  nf seed-hf-cache ~/.cache/huggingface/hub --upload-limit 10M",
        ),
        "seed-status" => Some(
            "\
nf seed-status — Announce your seeding status for a model

Usage:
  nf seed-status <org/model> [options]

Options:
  --seeding                Mark status as actively seeding (default)
  --no-seeding             Mark status as no longer seeding
  --slice <id>             Slice ID being seeded (repeatable)
  --content <text>         Optional status note
  --nsec <nsec1...>        Nostr signing key (or NF_NSEC / saved nkey)
  --nsec-file <path>       Read Nostr signing key from file
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf seed-status Qwen/Qwen2.5-7B-Instruct --seeding
  nf seed-status Qwen/Qwen2.5-7B-Instruct --no-seeding",
        ),
        "search" => Some(
            "\
nf search — Search catalog models and datasets

Usage:
  nf search <query> [options]

Options:
  --hf                     Also search Hugging Face upstream
  --dataset                Search datasets instead of models
  --limit <n>              Maximum number of results
  --no-upstream            Query Nostr relays only
  --author <npub>          Restrict to trusted author (repeatable)
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf search \"llama 3.2 gguf\"
  nf search qwen --limit 10 --hf",
        ),
        "info" => Some(
            "\
nf info — Show metadata, files, hashes, and swarm health

Usage:
  nf info <org/model> [options]

Options:
  --dataset                Look up a dataset entry
  --revision <sha>         Show a specific revision
  --no-upstream            Query Nostr relays only
  --author <npub>          Restrict to trusted author (repeatable)
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf info bartowski/Llama-3.2-3B-Instruct-GGUF
  nf info cais/mmlu --dataset",
        ),
        "revisions" => Some(
            "\
nf revisions — List published revisions of a model or dataset

Usage:
  nf revisions <org/model> [options]

Options:
  --dataset                List revisions for a dataset
  --no-upstream            Query Nostr relays only
  --author <npub>          Restrict to trusted author (repeatable)
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf revisions Qwen/Qwen2.5-7B-Instruct
  nf revisions cais/mmlu --dataset --no-upstream",
        ),
        "verify" => Some(
            "\
nf verify — Verify downloaded files against a Nostr event

Usage:
  nf verify --event-file <ev.json> [--dir <path>]

Options:
  --event-file <file>      Signed Nostr kind-2003 event JSON (required)
  --dir <path>             Directory containing files (default: .)

Examples:
  nf verify --event-file event.json --dir ./downloads/model",
        ),
        "publish" => Some(
            "\
nf publish — Hash, create .torrent, and publish to Nostr

Usage:
  nf publish <dir> --id <org/model> [options]
  nf publish <dir> --from-hf <org/model> [options]

Options:
  --id <org/model>         Catalog model or dataset identifier
  --from-hf <org/name>     Prefill metadata, pin revision & HF webseed
  --type <kind>            model (default) or dataset (--dataset)
  --title <text>           Human-readable display title
  --license <spdx>         License identifier (e.g. apache-2.0)
  --arch <name>            Architecture (e.g. llama, qwen2)
  --quant <name>           Quantization (e.g. Q4_K_M, BF16)
  --params <size>          Parameter count (e.g. 7B, 70B)
  --description <text>     Model card summary
  --revision <sha>         Upstream commit SHA
  --upstream <url>         Upstream repository URL
  --webseed <url>          BEP-19 web seed URL (repeatable)
  --flat-webseed <url>     Flat HTTP web seed base URL (repeatable)
  --no-hf-webseed          Skip HF flat webseed when using --from-hf
  --ipfs <cid>             IPFS CID mirror (repeatable)
  --piece-length <n>       Power-of-two piece length >= 16384 (BEP-52)
  --tracker <url>          Tracker URL (repeatable)
  --no-default-trackers    Omit built-in public trackers
  --out <dir>              Write .torrent and event JSON to directory
  --nsec <nsec1...>        Nostr signing key (or NF_NSEC / saved nkey)
  --nsec-file <path>       Read Nostr signing key from file
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf publish ./model --id org/my-model --license apache-2.0
  nf publish ./qwen --from-hf Qwen/Qwen2.5-7B-Instruct --nsec nsec1...",
        ),
        "claim" => Some(
            "\
nf claim — Create/load publisher key & HF verification snippet

Usage:
  nf claim <org> [options]

Options:
  --space <org/space>      Verify via a Hugging Face Space instead
  --key-file <path>        Key path (default: nkey or publisher.key)
  --verify                 Trigger live verification on nostrface.co

Examples:
  nf claim my-ai-lab
  nf claim my-ai-lab --verify",
        ),
        "profile" => Some(
            "\
nf profile — Configure Nostr identity, Lightning Zaps & Monero Xaps

Usage:
  nf profile [options]

Options:
  --show                   Show current profile (default if no edits)
  --name <str>             Display name (kind:0 name)
  --about <str>            Short bio or lab description (kind:0 about)
  --lud16 <user@domain>    Lightning Address for NIP-57 Zaps
  --xmr <addr>             Monero mainnet address (kind:10133 + kind:0)
  --website <https://...>  Website URL (must start with https://)
  --picture <https://...>  Avatar image URL (must start with https://)
  --nsec <nsec1...>        Nostr signing key (or NF_NSEC / saved nkey)
  --nsec-file <path>       Read Nostr signing key from file
  --key-file <path>        Key file (default: nkey or publisher.key)
  --relay, --relays <url>  Nostr relay URL(s), comma-separated
  --json                   Output structured JSON

Examples:
  nf profile --show
  nf profile --name \"OpenLab\" --lud16 lab@getalby.com
  nf profile --xmr 89BX1B... --json",
        ),
        "patch" => Some(
            "\
nf patch — Inspect, list, publish, export, or apply weight patches

Usage:
  nf patch inspect <file|event-id>
  nf patch list [--base <org/model>] [--limit N]
  nf patch publish <file> --base <org/model> [options]
  nf patch export <event-id> --out <file> [--zlib]
  nf patch apply <file|event-id> --model <path> [options]

Options:
  --base <org/model>       Base model ID (for list/publish)
  --title <text>           Patch title (for publish)
  --summary <text>         Patch description (for publish)
  --model <path>           Target model file or dir (for apply)
  --out <path>             Output file path (for export/apply)
  --zlib                   Export compressed .zlib payload
  --dry-run                Preview publish or apply without writing
  --limit <n>              Max results (for list)
  --nsec <nsec1...>        Nostr signing key (or NF_NSEC / saved nkey)
  --nsec-file <path>       Read Nostr signing key from file
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf patch list --base Qwen/Qwen2.5-7B-Instruct
  nf patch apply ./fix.safetensors --model ./model.safetensors --dry-run",
        ),
        "comment" => Some(
            "\
nf comment — Post a review or comment on a model

Usage:
  nf comment <org/model> --content <text> [options]

Options:
  --content <text>         Comment body text (required)
  --nsec <nsec1...>        Nostr signing key (or NF_NSEC / saved nkey)
  --nsec-file <path>       Read Nostr signing key from file
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf comment Qwen/Qwen2.5-7B-Instruct --content \"Verified Q4_K_M works\"",
        ),
        "report" => Some(
            "\
nf report — Report spam, malware, or mislabeled entries

Usage:
  nf report <org/model> --type <reason> [options]

Options:
  --type <reason>          spam|mislabeled|malware|scam|other (required)
  --content <text>         Additional details for the report
  --nsec <nsec1...>        Nostr signing key (or NF_NSEC / saved nkey)
  --nsec-file <path>       Read Nostr signing key from file
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf report spam/fake-model --type spam --content \"Corrupted weights\"",
        ),
        "import" => Some(
            "\
nf import — Import catalog entries from an external source

Usage:
  nf import <openface|pirateface|6529> [org/name ...] [options]

Options:
  --limit <n>              Maximum number of entries to import
  --type <kind>            Filter by model or dataset
  --min-seeders <n>        Minimum seeder count threshold
  --with-health            Fetch swarm health counts during import
  --scrape                 Live-scrape trackers before publishing
  --timeout <dur>          Tracker scrape timeout
  --dry-run                Preview imported events without publishing
  --force                  Re-publish entries already in catalog
  --file <path>            Import from a local snapshot file
  --url <url>              Override source feed URL
  --nsec <nsec1...>        Nostr signing key (or NF_NSEC / saved nkey)
  --nsec-file <path>       Read Nostr signing key from file
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf import openface --limit 25 --dry-run
  nf import pirateface --min-seeders 2 --scrape --nsec nsec1...",
        ),
        "scrape" => Some(
            "\
nf scrape — Query BitTorrent trackers for swarm health

Usage:
  nf scrape <org/model> | --all [options]

Options:
  --all                    Scrape all models in the relay catalog
  --tracker <url>          Additional tracker URL (repeatable)
  --no-default-trackers    Omit built-in public trackers
  --timeout <dur>          Per-tracker timeout (default: 8s)
  --publish                Publish updated health counts to Nostr
  --nsec <nsec1...>        Nostr signing key (or NF_NSEC / saved nkey)
  --nsec-file <path>       Read Nostr signing key from file
  --revision <sha>         Pin a specific revision
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf scrape bartowski/Llama-3.2-3B-Instruct-GGUF
  nf scrape --all --timeout 10s --publish --nsec nsec1...",
        ),
        "hf-import" => Some(
            "\
nf hf-import — Fetch repo metadata and file hashes from Hugging Face

Usage:
  nf hf-import <org/name> [options]

Options:
  --dataset                Fetch a Hugging Face dataset repository
  --revision <rev>         Branch, tag, or commit SHA (default: main)
  --out <dir>              Write hf-import.json into directory

Examples:
  nf hf-import Qwen/Qwen2.5-7B-Instruct
  nf hf-import cais/mmlu --dataset --out ./meta",
        ),
        "torznab" => Some(
            "\
nf torznab — Run a Torznab indexer server at /api

Usage:
  nf torznab [options]

Options:
  --port <port>            Listen port (default: 9117)
  --host <addr>            Bind address (default: 127.0.0.1)
  --json                   Enable JSON responses alongside XML
  --relay, --relays <url>  Nostr relay URL(s) (required or NF_RELAYS)

Examples:
  nf torznab --port 9117 --relay wss://relay.nostrface.co
  nf torznab --port 9117 --json",
        ),
        "upgrade" | "update" => Some(
            "\
nf upgrade — Verify SHA-256 and self-update nf binary (alias: update)

Usage:
  nf upgrade [options]

Options:
  --check                  Check for updates without installing
  --force                  Reinstall even if already on target version
  --version <tag>          Install a specific release tag (e.g. v1.2.0)

Examples:
  nf upgrade --check
  nf upgrade",
        ),
        "version" | "--version" | "-V" => Some(
            "\
nf version — Print CLI version and build metadata

Usage:
  nf version
  nf --version

Examples:
  nf version
  nf --version",
        ),
        "doctor" => Some(
            "\
nf doctor — Check local BitTorrent, tracker, and relay connectivity

Usage:
  nf doctor [options]

Options:
  --bt-port <port>         BitTorrent listen port to test (51413)
  --tracker <url>          Tracker URL to probe (repeatable)
  --relay, --relays <url>  Nostr relay URL(s) to probe

Examples:
  nf doctor
  nf doctor --bt-port 51413",
        ),
        "relay" => Some(
            "\
nf relay — Run a local SQLite-WAL NostrFace relay

Usage:
  nf relay [options]

Options:
  --port <port>            Listen port (default: 7284)
  --host <addr>            Bind address (default: 127.0.0.1; 0.0.0.0 for LAN)
  --data <path>            SQLite DB path (default: <data-dir>/relay/events.db)
  --sync                   Mirror public catalog (/snapshot.json) on startup

Examples:
  nf relay --sync
  nf relay --host 0.0.0.0 --port 7284 --sync",
        ),
        "login" => Some(
            "\
nf login — Link browser Nostr key to local CLI (~/.config/nostrface/nkey)

Usage:
  nf login [options]

Options:
  --origin <url>           Web app origin (default: https://nostrface.co)
  --no-open                Print URL & code without launching browser

Examples:
  nf login
  nf login --no-open
  nf login --origin http://127.0.0.1:5173",
        ),
        "key" => Some(
            "\
nf key — Manage local Nostr signing key (~/.config/nostrface/nkey)

Usage:
  nf key [show] [--reveal]
  nf key login [--origin <url>] [--no-open]
  nf key generate [--force]
  nf key import [--nsec-file <path>] [--force]
  nf key clear

Options:
  --reveal                 Include secret nsec1... in show output
  --nsec-file <path>       Read secret key from file (for show/import)
  --force                  Overwrite existing ~/.config/nostrface/nkey
  --origin <url>           Web app origin (for key login)
  --no-open                Do not launch browser (for key login)

Examples:
  nf key show
  nf key generate
  nf key import --nsec-file ./backup.nsec --force",
        ),
        "wot" => Some(
            "\
nf wot — Manage local Web-of-Trust follow/mute graph

Usage:
  nf wot <action> [npub|hex] [options]

Actions:
  status | sync | check | follow | unfollow | mute | unmute | root

Options:
  --root <npub|hex>        Override Web-of-Trust root pubkey
  --max-distance <n>       Maximum follow-graph hop distance
  --include-overmuted      Include pubkeys muted by many follows
  --no-wot                 Disable Web-of-Trust filtering
  --sync-graph             Refresh local graph before running
  --no-public-relays       Use only explicitly configured relays
  --publish                Publish updated follow/mute list to relays
  --nsec <nsec1...>        Nostr signing key (or NF_NSEC env)
  --relay, --relays <url>  Nostr relay URL(s), comma-separated

Examples:
  nf wot status
  nf wot follow npub1... --publish",
        ),
        _ => None,
    }
}
