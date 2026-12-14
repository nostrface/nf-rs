# nf-rs — Rust CLI for NostrFace

Single-binary Rust implementation of the [NostrFace](https://nostrface.co) CLI (`nf`) — uncensorable open-weight AI model & dataset discovery, SHA-256 verification, BEP-47/52 hybrid torrent packing, BitTorrent P2P, Torznab indexing, and Nostr `kind:2003` / `kind:2005` relay tooling.

## Build & Test

```bash
cargo build --release -p nf
cargo test --workspace
```

## Architecture

- **`crates/nf-core`**: Core protocol library — canonical bencode, BEP-52 Merkle trees & hybrid v1+v2 torrents (libtorrent-verified golden fixtures), NIP-01/NIP-35/NIP-56 events signed with constant-time `k256` BIP-340 Schnorr, magnets, relay pool (`ws://` + `wss://`), and Hugging Face metadata prefill.
- **`crates/nf`**: Full `nf` CLI (`pull`, `seed`, `cross-seed`, `pledge`, `publish`, `search`, `info`, `verify`, `scrape`, `run`, `hf-import`, `import`, `comment`, `seed-status`, `report`, `torznab`).

## License

MIT — see [LICENSE](LICENSE).
