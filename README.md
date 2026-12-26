# nf-rs — Rust CLI & Relay for NostrFace

Single-binary Rust implementations of the [NostrFace](https://nostrface.co) CLI (`nf`) and high-efficiency SQLite-WAL relay (`nf-relay`) — uncensorable open-weight AI model & dataset discovery, native BitTorrent P2P seeding/fetching (`librqbit` 9.x), streaming SHA-256 verification, BEP-47/52 hybrid torrent packing (libtorrent, OpenFace, and PirateFace `PACKING_SPEC.md` v1), Torznab indexing, and Nostr `kind:2003` / `kind:2005` relay infrastructure.

## Build & Test

```bash
cargo build --release -p nf -p nf-relay
cargo test --workspace
```

## Features

- **SQLite-WAL NostrFace Relay (`crates/nf-relay`):** Drop-in low-RAM (`~60–100 MB` RSS vs `400–650 MB` Node V8) replacement for `server/relay` powered by `axum` + bundled SQLite WAL (`events` + indexed `event_tags`). Automatic first-boot streaming migration from legacy `events.json` (+ `.wal`), pre-gzipped HTTP views (`/catalog-index.json` v2, `/stats.json`, `/snapshot.json`, `/patches.json`, `/oap-lineage.json`, `/hf-metrics.json`, `/model/:hash.json`), NIP-01/09/11/25/28/35/56/59 validation, and per-IP connection/message rate limiting.

- **Native Rust BitTorrent P2P Engine (`crates/nf/src/rqbit_engine.rs`):** Powered by `librqbit` 9.x (TCP, uTP, BEP-5 DHT, BEP-9 magnet metadata, tracker announces, upload/download rate caps) with built-in virtual BEP-47 `.pad/*` support for BEP-52 hybrid torrents (zero `.pad/` files written to disk).
- **Audited Constant-Time Crypto (`crates/nf-core/src/event.rs`):** BIP-340 Schnorr signing & verification via RustCrypto `k256` (`sign_raw`/`verify_raw` over raw 32-byte NIP-01 event IDs with OS entropy).
- **Real TLS Relay Pool & Streaming HTTPS (`rustls` + `tungstenite` + `ureq`):**
  - Connects natively to `ws://` and `wss://` Nostr relays (`wss://relay.nostrface.co`, `wss://relay2.nostrface.co`, `wss://relay3.nostrface.co`).
  - Constant-RAM (64 KiB buffer) streaming `https://` WebSeed downloads with `Range` resume, `HF_TOKEN` auth on Hugging Face hosts, and SHA-256 verification before atomic rename.
- **Full Packing, Slices, IPFS & Cross-Seeding Parity (`crates/nf-core`, `crates/nf`):**
  - BEP-52 hybrid v1+v2 torrents (verified byte-for-byte against libtorrent 2.1.3 golden fixtures), PirateFace `PACKING_SPEC.md` v1 indexed `.pad/<n>-<len>` + ladder + 1-file multi-file, and OpenAgents (`~/.openagents/models`) store discovery alongside HF, Ollama, LM Studio, and ModelScope.
  - **BEP-47/52 Slice Seeding (`--slice s00`):** Deterministic ~8 GiB piece-aligned slice partitioning (`crates/nf-core/src/slices.rs`) with selective slice downloads/partial seeding (`nf pull <org/name> --slice s00 [--seed]`) and `kind:2005` slice announcements (`nf seed-status <org/name> --slice s00`).
  - **IPFS Censorship-Resistant Fallback & `6529` Enrichment:** Emit/parse `["ipfs", "<cid>"]` tags (`nf publish --ipfs <cid>`), SHA-256-verified IPFS gateway fallback after WebSeeds during `pull`/`download`, and `nf import 6529` enrichment matching exact `repo+revision` or full weight-shard SHA-256s.
  - **Local `HF_ENDPOINT` Proxy (`nf serve` / `nf hf-proxy`):** Drop-in Hugging Face Hub proxy on `127.0.0.1:8765` (`export HF_ENDPOINT=http://127.0.0.1:8765`) serving models & datasets via P2P/WebSeed/IPFS with strict SHA-256 verification, local caching, HTTP `206 Range` support, and optional upstream fallback (`--no-upstream`).
  - **Universal Hugging Face Upstream Fallback (`nf` as a Drop-In `hf` Replacement):** Every subcommand (`pull`, `run`, `info`, `search`, `revisions`, `seed`, `serve`, and `ui`) queries NostrFace `kind:2003` relays first and seamlessly falls back to Hugging Face Hub when a model or dataset isn't archived yet (`--no-upstream` / `NF_NO_UPSTREAM=1` to force relay-only mode). Verifies LFS weights via streamed SHA-256 and non-LFS Git files (`config.json`, `tokenizer.json`, `README.md`) via exact byte size + Git blob SHA-1 before atomic rename, and supports one-step BEP-47/52 auto-archiving & seeding via `nf pull <org/name> --publish [--seed]`.
  - **Embedded Local Web UI & Local SQLite Relay (`nf ui [--local-relay]` / `nf relay`):** Zero-CDN single-binary local dashboard (dark/light mode, live seed telemetry, 1-click embedded SQLite-WAL local/LAN relay with full catalog mirroring and loopback-first query short-circuiting, disk-cached `stats.json` with `ETag`/`304`, live relay & `0600` `nKey` management, unarchived Hugging Face discovery with one-click `Pull & Archive`, and zero-copy Ollama `.gguf` `kind:2003` publishing & auto-seeding).
  - **Watch-Rescan Caching (`cross-seed --daemon` / `--watch`):** Stat-keyed `(dev, ino, size, mtime)` SHA-256 cache and failed-swarm fingerprint memoization avoid re-hashing unchanged files or re-verifying mismatched swarms on periodic rescans.
  - Full command surface: `ui`, `relay`, `pull`, `seed`, `cross-seed`, `pledge`, `publish`, `search`, `info`, `revisions`, `verify`, `scrape`, `run`, `hf-import`, `import` (`openface|pirateface|6529`), `comment`, `seed-status`, `report`, `torznab`, `serve` (`hf-proxy`), `profile`, `patch`, `doctor`, `wot`, `upgrade`.

## License

MIT — see [LICENSE](LICENSE).
