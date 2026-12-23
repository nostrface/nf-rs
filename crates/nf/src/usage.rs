//! USAGE text — verbatim parity of apps/cli/src/cli.ts USAGE at e807da9,
//! including the pledge line.

pub fn usage() -> String {
    [
    "usage (NostrFace CLI — https://nostrface.co):",
    "  nf pull|download <org/name> [--dir ./org/name] [--dataset] [--slice s00] [--revision sha] [--publish [--nsec nsec1...]] [--no-upstream] [--hf-mirrors url1,url2] [--author npub]... [--relay ws://a | --relays a,b]",
    "       [--no-p2p] [--no-dht] [--tracker url]... [--peer-timeout 15s] [--upload-limit 10M] [--download-limit 50M] [--bt-port 51413] [--max-conns 55] [--seed [--seed-ratio N] [--seed-time 1h]]",
    "  nf run <org/name|infohash> [--dir ./models] [--runtime auto|llama-server|llama-cli|mlx-lm|vllm|ollama] [--file quant.gguf] [--port 8080] [--chat] [--publish] [--no-upstream] [--dry-run] [-- <runtime args>]",
    "  nf seed <dir> --id <org/name> [--publish [--nsec nsec1...]] [--torrent f.torrent] [--name N] [--piece-length N] [--upload-limit 10M] [--bt-port 51413] [--max-conns 55] [--seed-ratio N] [--seed-time 1h]",
    "  nf seed-hf-cache [cacheDir] [--publish --nsec nsec1...] [--dry-run] [--filter substr] [--type model|dataset] [--limit N] [--upload-limit 10M] [--bt-port 51413] [--seed-ratio N] [--seed-time 1h]",
    "  nf pledge [--disk 50G] [--upload-limit 5M] [--dir <path>] [--bt-port 51413] [--max-conns 40] [--yes] [--dry-run] [--reconfigure] [--startup | --no-startup] [--no-cross-seed] [--uninstall]",
    "  nf cross-seed [--auto] [--dir <path>]... [--staging-dir <path>] [--dry-run] [--watch 30m | --daemon] [--filter substr] [--type model|dataset] [--limit N] [--upload-limit 10M] [--bt-port 51413] [--max-conns 55] [--seed-ratio N] [--seed-time 1h]",
    "  nf publish <dir> --id org/name [--type model|dataset] [meta flags] [--ipfs cid]... [--tracker url]... [--no-default-trackers] [--relays ws://...] [--nsec nsec1...]",
    "  nf search <query> [--hf] [--dataset] [--limit N] [--no-upstream] [--relay ws://a | --relays a,b]",
    "  nf info <org/model> [--dataset] [--revision sha] [--no-upstream] [--relay ws://a | --relays a,b]",
    "  nf revisions <org/model> [--dataset] [--no-upstream] [--author npub]... [--relay ws://a | --relays a,b]",
    "  nf verify --event-file ev.json --dir ./downloads",
    "  nf scrape <org/name> | --all [--tracker url]... [--no-default-trackers] [--timeout 8s] [--publish --nsec nsec1...]",
    "  nf hf-import <org/name> [--dataset] [--revision rev] [--out dir]",
    "  nf import <openface|pirateface|6529> [org/name ...] [--limit N] [--type model|dataset] [--min-seeders N] [--with-health] [--scrape] [--dry-run] [--relays ws://...] [--nsec nsec1...]",
    "  nf patch <inspect|list|publish|export|apply> [file|eventId] [--base org/model] [--title T] [--model path] [--out path] [--zlib] [--dry-run] [--relays ws://...] [--nsec nsec1...]",
    "  nf claim <org> [--space <org/space>] [--key-file <path>] [--verify]   (create/load local Publisher Key & HF README snippet)",
    "  nf publish <dir> --from-hf <org/name> [--dataset] [meta flags]   (HF prefill + revision pin + flat webseed)",
    "  nf comment <modelId> --content ... [--relay ws://a | --relays a,b]",
    "  nf seed-status <modelId> [--slice s00]... [--seeding | --no-seeding] [--relay ws://a | --relays a,b]",
    "  nf report <modelId> --type spam|mislabeled|malware|scam|other [--relay ws://a | --relays a,b]",
    "  nf torznab --port 9117 --relay ws://a [--json]   (Torznab indexer at /api)",
    "  nf ui [--port 8765] [--no-open] [--cache-dir <path>] [--relay ws://...]   (local web UI + HF_ENDPOINT mirror)",
    "  nf serve|hf-proxy [--ui] [--port 8765] [--cache-dir <path>] [--no-p2p] [--no-upstream] [--upstream url] [--relay ws://...]   (local HF_ENDPOINT proxy)",
    "  nf upgrade [--check] [--force] [--version vX.Y.Z]   (verify SHA-256 & self-update)",
    "  nf version | --version",
    ]
    .join("\n")
}