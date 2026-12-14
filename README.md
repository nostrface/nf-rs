# nf-rs — Rust CLI for NostrFace

Single-binary Rust implementation of the [NostrFace](https://nostrface.co) CLI (`nf`) — uncensorable open-weight AI model & dataset discovery, streaming SHA-256 verification, BEP-47/52 hybrid torrent packing (libtorrent, OpenFace, and PirateFace `PACKING_SPEC.md` v1), Torznab indexing, and Nostr `kind:2003` / `kind:2005` relay tooling.

## Build & Test

```bash
cargo build --release -p nf
cargo test --workspace
```

## Features

- **Audited Constant-Time Crypto (`crates/nf-core/src/event.rs`):** BIP-340 Schnorr signing and verification via RustCrypto `k256`.
- **Real TLS Relay Pool & Streaming HTTPS (`rustls` + `tungstenite` + `ureq`):**
  - Connects natively to `ws://` and `wss://` Nostr relays (`wss://relay.nostrface.co`, `wss://relay2.nostrface.co`).
  - Constant-RAM (64 KiB buffer) streaming `https://` WebSeed downloads with `Range` resume, `HF_TOKEN` support for gated repos, and SHA-256 verification before atomic rename.
  - Live `nf pledge --dry-run` against `https://nostrface.co/api/stats.json` and `nf hf-import` against `https://huggingface.co`.
- **Full Packing & Store Parity (`crates/nf-core`, `crates/nf`):**
  - BEP-52 hybrid v1+v2 torrents (verified byte-for-byte against libtorrent 2.1.3 golden fixtures), PirateFace `PACKING_SPEC.md` v1 indexed `.pad/<n>-<len>` + ladder + 1-file multi-file, and OpenAgents (`~/.openagents/models`) store discovery.
  - Full command surface: `pull`, `seed`, `cross-seed`, `pledge`, `publish`, `search`, `info`, `verify`, `scrape`, `run`, `hf-import`, `import`, `comment`, `seed-status`, `report`, `torznab`.

## Roadmap

- Replace the lightweight in-crate BitTorrent wire/DHT transport in `crates/nf/src/engine.rs` with full `librqbit` public-swarm P2P (BEP-9 `ut_metadata`, public DHT bootstrap, multi-MB piece lengths, virtual BEP-47 `.pad/*` chunk store).

## License

MIT — see [LICENSE](LICENSE).
