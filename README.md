# nf-rs — Rust CLI for NostrFace

Single-binary Rust implementation of the [NostrFace](https://nostrface.co) CLI (`nf`) — uncensorable open-weight AI model & dataset discovery, native BitTorrent P2P seeding/fetching (`librqbit` 9.x), streaming SHA-256 verification, BEP-47/52 hybrid torrent packing (libtorrent, OpenFace, and PirateFace `PACKING_SPEC.md` v1), Torznab indexing, and Nostr `kind:2003` / `kind:2005` relay tooling.

## Build & Test

```bash
cargo build --release -p nf
cargo test --workspace
```

## Features

- **Native Rust BitTorrent P2P Engine (`crates/nf/src/rqbit_engine.rs`):** Powered by `librqbit` 9.x (TCP, uTP, BEP-5 DHT, BEP-9 magnet metadata, tracker announces, upload/download rate caps) with built-in virtual BEP-47 `.pad/*` support for BEP-52 hybrid torrents (zero `.pad/` files written to disk).
- **Audited Constant-Time Crypto (`crates/nf-core/src/event.rs`):** BIP-340 Schnorr signing & verification via RustCrypto `k256` (`sign_raw`/`verify_raw` over raw 32-byte NIP-01 event IDs with OS entropy).
- **Real TLS Relay Pool & Streaming HTTPS (`rustls` + `tungstenite` + `ureq`):**
  - Connects natively to `ws://` and `wss://` Nostr relays (`wss://relay.nostrface.co`, `wss://relay2.nostrface.co`).
  - Constant-RAM (64 KiB buffer) streaming `https://` WebSeed downloads with `Range` resume, `HF_TOKEN` auth on Hugging Face hosts, and SHA-256 verification before atomic rename.
- **Full Packing & Cross-Seeding Parity (`crates/nf-core`, `crates/nf`):**
  - BEP-52 hybrid v1+v2 torrents (verified byte-for-byte against libtorrent 2.1.3 golden fixtures), PirateFace `PACKING_SPEC.md` v1 indexed `.pad/<n>-<len>` + ladder + 1-file multi-file, and OpenAgents (`~/.openagents/models`) store discovery alongside HF, Ollama, LM Studio, and ModelScope.
  - Full command surface: `pull`, `seed`, `cross-seed`, `pledge`, `publish`, `search`, `info`, `verify`, `scrape`, `run`, `hf-import`, `import`, `comment`, `seed-status`, `report`, `torznab`.

## License

MIT — see [LICENSE](LICENSE).
