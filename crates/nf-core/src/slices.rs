//! Deterministic BEP-47/52 piece-aligned slice partitioning & decentralized
//! replication coverage computation (zero central coordinator).
//!
//! Rust parity of `packages/core/src/slices.ts`.
//!
//! Because BEP-47 aligns every file in a multi-file hybrid torrent to a piece
//! boundary and BEP-52 orders files bytewise per path component (`file tree`
//! traversal order), grouping consecutive files into ~8 GiB buckets yields
//! contiguous, non-overlapping piece ranges (`s00`, `s01`, …) that any small-disk
//! node can independently pull and seed in standard BitTorrent.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use crate::nip35::{now_secs, ParsedModelFile};
use crate::social::ParsedSeedingStatus;

/// Target slice size: 8 GiB (~7.5–8.5 GB per bucket for multi-shard LLMs).
pub const DEFAULT_SLICE_TARGET_BYTES: u64 = 8 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelSlice {
    /// Zero-padded deterministic slice identifier, e.g. "s00", "s01", "s12".
    pub id: String,
    /// Zero-based slice index.
    pub index: usize,
    /// Files belonging to this slice, in canonical BEP-52 file-tree order.
    pub files: Vec<ParsedModelFile>,
    /// Sum of real file bytes in this slice.
    pub total_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceReplicationRow {
    pub slice: ModelSlice,
    /// Tracker-reported full seeders (or full-archive Nostr seeders, whichever is higher).
    pub full_seeders: usize,
    /// Distinct Nostr pubkeys announcing partial seeding of this specific slice.
    pub partial_seeders: usize,
    /// Total seeders able to serve every byte of this slice (`full_seeders + partial_seeders`).
    pub total_seeders: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceCoverageSummary {
    pub slices: Vec<SliceReplicationRow>,
    pub total_slices: usize,
    pub covered_slices: usize,
    pub coverage_pct: u64,
    pub full_nodes: usize,
    pub partial_nodes: usize,
    pub min_replication: usize,
}

/// BEP-52 component-wise UTF-8 byte path comparator (matches `hybrid.rs` / `slices.ts`).
pub fn compare_file_tree_paths(a: &str, b: &str) -> Ordering {
    let ca: Vec<&str> = a.split('/').collect();
    let cb: Vec<&str> = b.split('/').collect();
    let n = ca.len().min(cb.len());
    for i in 0..n {
        let ord = ca[i].as_bytes().cmp(cb[i].as_bytes());
        if ord != Ordering::Equal {
            return ord;
        }
    }
    ca.len().cmp(&cb.len())
}

pub fn format_slice_id(index: usize) -> String {
    format!("s{:02}", index)
}

/// Normalize user input (`s03`, `S3`, `3`) to canonical `"s03"`; returns `None` if invalid.
pub fn normalize_slice_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let digits = trimmed
        .strip_prefix('s')
        .or_else(|| trimmed.strip_prefix('S'))
        .unwrap_or(trimmed);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx = digits.parse::<usize>().ok()?;
    if idx > 9999 {
        return None;
    }
    Some(format_slice_id(idx))
}

/// Deterministically partition a model's file list into piece-aligned ~8 GiB slices
/// purely from its `kind:2003` `file` tags (zero central server or coordinator).
pub fn partition_model_slices(
    files: &[ParsedModelFile],
    target_bytes: Option<u64>,
) -> Vec<ModelSlice> {
    if files.is_empty() {
        return Vec::new();
    }
    let cap = target_bytes
        .filter(|&b| b > 0)
        .unwrap_or(DEFAULT_SLICE_TARGET_BYTES);
    let mut sorted = files.to_vec();
    sorted.sort_by(|a, b| compare_file_tree_paths(&a.name, &b.name));

    let mut slices: Vec<ModelSlice> = Vec::new();
    let mut cur_files: Vec<ParsedModelFile> = Vec::new();
    let mut cur_size: u64 = 0;

    for f in sorted {
        let sz = f.size;
        if !cur_files.is_empty() && cur_size.saturating_add(sz) > cap {
            let index = slices.len();
            slices.push(ModelSlice {
                id: format_slice_id(index),
                index,
                files: std::mem::take(&mut cur_files),
                total_size: cur_size,
            });
            cur_size = 0;
        }
        cur_files.push(f);
        cur_size = cur_size.saturating_add(sz);
    }
    if !cur_files.is_empty() {
        let index = slices.len();
        slices.push(ModelSlice {
            id: format_slice_id(index),
            index,
            files: cur_files,
            total_size: cur_size,
        });
    }
    slices
}

/// Find a slice by id (`s03`, `s3`, or `3`).
pub fn find_slice<'a>(slices: &'a [ModelSlice], raw_id: &str) -> Option<&'a ModelSlice> {
    let norm = normalize_slice_id(raw_id)?;
    slices.iter().find(|s| s.id == norm)
}

/// Compute decentralized slice replication coverage by combining tracker-scraped
/// full seeders with voluntary signed Nostr `kind:2005` seeding announcements
/// (full seeders have `slices: []`; partial slice nodes tag `["slice", "s03"]`).
pub fn compute_slice_coverage(
    slices: &[ModelSlice],
    tracker_seeders: usize,
    statuses: &[ParsedSeedingStatus],
    max_age_seconds: Option<i64>,
    now_seconds: Option<i64>,
) -> SliceCoverageSummary {
    let max_age = max_age_seconds.unwrap_or(7 * 86_400);
    let now = now_seconds.unwrap_or_else(now_secs);
    let cutoff = if max_age > 0 { now - max_age } else { 0 };

    // Keep newest status event per pubkey so a node updating its slice list doesn't double count.
    let mut latest_by_pubkey: HashMap<String, &ParsedSeedingStatus> = HashMap::new();
    for st in statuses {
        if cutoff > 0 && st.event.created_at < cutoff {
            continue;
        }
        let pk = st.event.pubkey.to_lowercase();
        match latest_by_pubkey.get(&pk) {
            Some(prev) if prev.event.created_at >= st.event.created_at => {}
            _ => {
                latest_by_pubkey.insert(pk, st);
            }
        }
    }

    let valid_slice_ids: HashSet<&str> = slices.iter().map(|s| s.id.as_str()).collect();
    let mut full_pubkeys: HashSet<String> = HashSet::new();
    let mut partial_pubkeys: HashSet<String> = HashSet::new();
    let mut partial_by_slice: HashMap<String, HashSet<String>> = HashMap::new();

    for (pk, st) in latest_by_pubkey {
        let claimed: Vec<String> = st
            .slices
            .iter()
            .filter_map(|s| normalize_slice_id(s))
            .filter(|s| valid_slice_ids.contains(s.as_str()))
            .collect();
        if claimed.is_empty() {
            full_pubkeys.insert(pk);
        } else {
            partial_pubkeys.insert(pk.clone());
            for sid in claimed {
                partial_by_slice.entry(sid).or_default().insert(pk.clone());
            }
        }
    }

    let full_nodes = tracker_seeders.max(full_pubkeys.len());
    let rows: Vec<SliceReplicationRow> = slices
        .iter()
        .map(|slice| {
            let partial_seeders = partial_by_slice
                .get(&slice.id)
                .map(|set| set.len())
                .unwrap_or(0);
            SliceReplicationRow {
                slice: slice.clone(),
                full_seeders: full_nodes,
                partial_seeders,
                total_seeders: full_nodes + partial_seeders,
            }
        })
        .collect();

    let total_slices = rows.len();
    let covered_slices = rows.iter().filter(|r| r.total_seeders > 0).count();
    let coverage_pct = if total_slices > 0 {
        ((covered_slices as f64 / total_slices as f64) * 100.0).round() as u64
    } else {
        0
    };
    let min_replication = rows.iter().map(|r| r.total_seeders).min().unwrap_or(0);

    SliceCoverageSummary {
        slices: rows,
        total_slices,
        covered_slices,
        coverage_pct,
        full_nodes,
        partial_nodes: partial_pubkeys.len(),
        min_replication,
    }
}
