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
pub mod oap_records;
pub use oap_records::{create_oap_archive_events, OapArchive, OapRecords};
pub mod patch;
pub mod relay;
pub mod slices;
pub mod social;
pub mod trackers;
pub mod verify;

pub use bencode::{bdecode, bencode, Bencodable, BValue};
pub use event::{finalize_event, verify_event, Event, EventTemplate};
pub use health::{
    classify_health, create_swarm_health_event, parse_swarm_health_event,
    parse_swarm_health_event_with_opts, HealthClass, SWARM_HEALTH_KIND, TRACKER_SCRAPE_SOURCE,
};
pub use hf::{fetch_hf_repo, HfImport, HfImportOptions, HfRepoType};
pub use hybrid::create_hybrid_torrent;
pub use magnet::{create_magnet, parse_magnet, MagnetOptions, ParsedMagnet};
pub use metainfo::{build_torrent, compute_info_hash, create_info_dict, create_metainfo};
pub use nip35::{
    build_model_tags, build_model_tags_with_oap_id, create_model_event,
    create_model_event_with_oap_id, detect_formats, ipfs_gateway_urls, is_valid_ipfs_cid,
    parse_model_event, parse_model_event_with_opts, ModelFile, ModelPublishInput, ModelType,
    ParsedModelEvent, ParsedModelFile, WebSeed, DEFAULT_IPFS_GATEWAYS,
};
pub use oap::{
    compare_oap_paths_component_wise, compute_oap_tree_sha256, compute_oap_tree_sha256_parsed,
    is_valid_oap_content_id,
    should_exclude_oap_path,
    OAP_LEGACY_MANIFEST_EVENT_KIND, OAP_LOCATION_EVENT_KIND, OAP_MANIFEST_EVENT_KIND, OAP_VERSION,
};
pub use patch::{
    base64_to_bytes, build_weight_patch_event_template, bytes_to_base64,
    create_weight_patch_event, decode_and_verify_weight_patch, dequantize_q4_nibble_vector,
    inspect_weight_patch_bytes, is_gguf_header, is_zlib_header, parse_glp_gguf_header,
    parse_safetensors_header, parse_weight_patch_event, parse_weight_patch_event_with_opts,
    zlib_compress, zlib_decompress, InspectedWeightPatch, ParsedGlpMetadata,
    ParsedSafetensorsHeader, ParsedWeightPatchEvent, Rank1LayerDescriptor, SafetensorsTensorInfo,
    VerifiedWeightPatch, WeightPatchEventBuild, WeightPatchFormat, WeightPatchInput,
    GLP_GGUF_ENCODING, MAX_GLP_PATCH_RAW_BYTES, MAX_GLP_PATCH_ZLIB_BYTES, MAX_PATCH_RAW_BYTES,
    MAX_PATCH_ZLIB_BYTES, MAX_QR_BINARY_BYTES, PATCH_ENCODING, WEIGHT_PATCH_EVENT_KIND,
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
