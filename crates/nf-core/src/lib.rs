//! nostrface core protocol library — Rust parity of `packages/core`
//! (NIP-01/35 event construction & parsing, strict secp256k1 verification,
//! BEP-52 hybrid torrent build/parse, magnet URIs, relay pool, SHA-256
//! verification, Hugging Face prefill, OAP v0.5 tree identity & dual-emission).
//!
//! All tests are offline: local fixtures and a mocked local HTTP/WS server.
//! No public relays, trackers, DHT or Hugging Face API are contacted.

pub mod bencode;
pub mod event;
pub mod health;
pub mod hf;
pub mod hybrid;
pub mod magnet;
pub mod merkle;
pub mod metainfo;
pub mod nip35;
pub mod oap;
pub mod relay;
pub mod slices;
pub mod social;
pub mod trackers;
pub mod verify;

pub use bencode::{bdecode, bencode, Bencodable, BValue};
pub use event::{finalize_event, verify_event, Event, EventTemplate};
pub use health::{classify_health, create_swarm_health_event, parse_swarm_health_event, HealthClass};
pub use hf::{fetch_hf_repo, HfImport, HfImportOptions, HfRepoType};
pub use hybrid::create_hybrid_torrent;
pub use magnet::{create_magnet, parse_magnet, MagnetOptions, ParsedMagnet};
pub use metainfo::{build_torrent, compute_info_hash, create_info_dict, create_metainfo};
pub use nip35::{
    build_model_tags, build_model_tags_with_oap_id, create_model_event,
    create_model_event_with_oap_id, detect_formats, ipfs_gateway_urls, is_valid_ipfs_cid,
    parse_model_event, ModelFile, ModelPublishInput, ModelType, ParsedModelEvent, ParsedModelFile,
    WebSeed, DEFAULT_IPFS_GATEWAYS,
};
pub use oap::{
    compare_oap_paths_component_wise, compute_oap_tree_sha256, compute_oap_tree_sha256_parsed,
    create_oap_location_event, create_oap_manifest_event, is_valid_oap_content_id,
    should_exclude_oap_path, OapLocationEndpoint, OapLocationEventInput, OapManifestEventInput,
    OAP_LEGACY_MANIFEST_EVENT_KIND, OAP_LOCATION_EVENT_KIND, OAP_MANIFEST_EVENT_KIND, OAP_VERSION,
};
pub use relay::{RelayPool, RelayPoolOptions};
pub use slices::{
    compute_slice_coverage, find_slice, format_slice_id, normalize_slice_id,
    partition_model_slices, ModelSlice, SliceCoverageSummary, SliceReplicationRow,
    DEFAULT_SLICE_TARGET_BYTES,
};
pub use social::{
    classify_trust, create_comment_event, create_report_event, create_seeding_status_event,
    parse_comment_event, parse_report_event, parse_seeding_status_event, verify_signed_event,
    TrustAssessmentInput, TrustLevel,
};
pub use trackers::{resolve_trackers, ResolveTrackersOptions};
pub use verify::{all_verified, sha256_file, verify_file, VerifyStatus};
