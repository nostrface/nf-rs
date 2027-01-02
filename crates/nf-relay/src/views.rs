//! Pre-gzipped, streaming-built HTTP views (`/snapshot.json`, `/stats.json`,
//! `/catalog-index.json` v2, `/patches.json`, and `/model/:hash.json` index)
//! with zero bulk `Event` / `ParsedModelEvent` heap retention (~20-40 MB total RSS).

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use nf_core::{
    parse_model_event_with_opts, parse_weight_patch_event_with_opts, Event, ModelType,
    SWARM_HEALTH_KIND, TRACKER_SCRAPE_SOURCE,
};
use serde::ser::SerializeSeq;
use serde::{Serialize, Serializer};

use crate::policy::{is_hex_40_or_64, is_hex_len, tracker_scrape_key};
use crate::sidecars::{HfMetricEntry, HfMetricsReader};
use crate::store::RelayStore;

const VIEW_REBUILD_COALESCE: Duration = Duration::from_millis(1500);

/// Compact view holder: stores `gzip` bytes permanently (~250 KB - 8 MB) and only retains
/// uncompressed `plain` in RAM when small (<2 MiB); oversized views (`/snapshot.json`)
/// decompress from `gzip` on-demand if a client omits `Accept-Encoding: gzip`.
#[derive(Clone)]
pub struct EncodedJsonView {
    plain: Option<Arc<Vec<u8>>>,
    pub gzip: Arc<Vec<u8>>,
}

impl EncodedJsonView {
    fn from_plain_vec(plain_vec: Vec<u8>, retain_plain: bool) -> Self {
        let mut enc = GzEncoder::new(Vec::with_capacity(plain_vec.len() / 5), Compression::fast());
        let _ = enc.write_all(&plain_vec);
        let gz = enc.finish().unwrap_or_default();
        Self {
            plain: if retain_plain {
                Some(Arc::new(plain_vec))
            } else {
                None
            },
            gzip: Arc::new(gz),
        }
    }

    fn from_gzip_only(gz: Vec<u8>) -> Self {
        Self {
            plain: None,
            gzip: Arc::new(gz),
        }
    }

    pub fn has_plain(&self) -> bool {
        self.plain.is_some()
    }

    pub fn plain_bytes(&self) -> Vec<u8> {
        if let Some(ref p) = self.plain {
            return p.as_ref().clone();
        }
        let mut dec = GzDecoder::new(self.gzip.as_slice());
        let mut out = Vec::new();
        let _ = dec.read_to_end(&mut out);
        out
    }
}

#[derive(Clone)]
pub struct ModelLookupMeta {
    pub model_event_id: String,
    pub x_tag: String,
    pub d_tag_lower: String,
}

#[derive(Clone)]
pub struct BuiltViews {
    pub stats: EncodedJsonView,
    pub catalog_index: EncodedJsonView,
    pub patches: EncodedJsonView,
    pub model_lookup: HashMap<String, ModelLookupMeta>,
    pub health_event_id_by_hash: HashMap<String, String>,
    pub likes_by_hash: HashMap<String, usize>,
    pub hf_likes_by_hash: HashMap<String, u64>,
    pub trending_by_hash: HashMap<String, f64>,
    pub patch_ids_by_hash: HashMap<String, Vec<String>>,
    pub patch_ids_by_base: HashMap<String, Vec<String>>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ArchiveSummary {
    model_id: String,
    title: String,
    #[serde(rename = "type")]
    model_type: &'static str,
    info_hash_hex: String,
    info_hash_v2: Option<String>,
    oap_content_id: Option<String>,
    total_size: u64,
    formats: Vec<String>,
    license: Option<String>,
    architecture: Option<String>,
    quantization: Option<String>,
    params: Option<String>,
    base_model: Option<String>,
    revision: Option<String>,
    upstream: Option<String>,
    pubkey: String,
    event_id: String,
    hashes_published: bool,
    has_pickle: bool,
    files_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipfs_cids: Option<Vec<String>>,
    seeders: i64,
    leechers: i64,
    likes: usize,
    hf_likes: u64,
    trending_score: f64,
    completed: Option<i64>,
    scraped_at: Option<i64>,
    health_pubkey: Option<String>,
    pull_cmd: String,
    url: String,
    created_at: i64,
}

fn shell_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'_' | b'/' | b'@' | b':' | b'+' | b'-')
        })
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// True if `path` is a Python pickle or pickle-backed PyTorch/checkpoint binary
/// (`.pkl`, `.pickle`, `.pt`, `.pth`, `.ckpt`, `.joblib`, `.dill`, `.bin`,
/// optionally compressed with `.gz` / `.bz2` / `.xz` / `.zst` / `.lz4`).
pub fn is_pickle_file_path(path: &str) -> bool {
    let lower = path.trim().to_ascii_lowercase();
    let stripped = [".gz", ".bz2", ".xz", ".zst", ".lz4"]
        .iter()
        .find_map(|ext| lower.strip_suffix(ext))
        .unwrap_or(lower.as_str());
    [
        ".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib", ".dill", ".bin",
    ]
    .iter()
    .any(|ext| stripped.ends_with(ext))
}

struct LiveHealth {
    seeders: i64,
    leechers: i64,
    completed: Option<i64>,
    scraped_at: i64,
    pubkey: String,
}

fn parse_tag_nonneg_int(ev: &Event, name: &str) -> Option<i64> {
    let v = ev
        .tags
        .iter()
        .find(|t| t.first().map(|s| s.as_str()) == Some(name))
        .and_then(|t| t.get(1))?;
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse::<i64>().ok()
}

/// Forgiving kind-2005 tracker-scrape parser matching TS `parseSwarmHealthEvent(..., { skipSignatureVerification: true })`
/// (supports optional `completed` tag).
fn parse_stored_health(ev: &Event) -> Option<(String, LiveHealth)> {
    if ev.kind != SWARM_HEALTH_KIND {
        return None;
    }
    let is_scrape = ev.tags.iter().any(|t| {
        t.first().map(|s| s.as_str()) == Some("source")
            && t.get(1).map(|s| s.as_str()) == Some(TRACKER_SCRAPE_SOURCE)
    });
    if !is_scrape {
        return None;
    }
    let x = ev
        .tags
        .iter()
        .find(|t| t.first().map(|s| s.as_str()) == Some("x"))
        .and_then(|t| t.get(1))
        .map(|s| s.to_ascii_lowercase())?;
    if !is_hex_len(&x, 40) {
        return None;
    }
    let seeders = parse_tag_nonneg_int(ev, "seeders")?;
    let leechers = parse_tag_nonneg_int(ev, "leechers")?;
    let completed = parse_tag_nonneg_int(ev, "completed");
    Some((
        x,
        LiveHealth {
            seeders,
            leechers,
            completed,
            scraped_at: ev.created_at,
            pubkey: ev.pubkey.clone(),
        },
    ))
}

pub fn build_views_from_store(
    store: &RelayStore,
    trusted_scrapers: &HashSet<String>,
    hf_metrics: &HashMap<String, HfMetricEntry>,
) -> Result<BuiltViews, String> {
    let generated_at = now_secs();

    // Pass 1: Stream lightweight `kind:2005` health, `kind:7` likes, and `kind:2006` weight patches
    let mut health_by_pair: HashSet<String> = HashSet::new();
    let mut health_by_hash: HashMap<String, LiveHealth> = HashMap::new();
    let mut health_event_id_by_hash: HashMap<String, String> = HashMap::new();
    let mut like_pubkeys_by_hash: HashMap<String, HashSet<String>> = HashMap::new();
    let mut patch_raw_strings: Vec<String> = Vec::new();
    let mut patch_ids_by_hash: HashMap<String, Vec<String>> = HashMap::new();
    let mut patch_ids_by_base: HashMap<String, Vec<String>> = HashMap::new();

    store.stream_view_events_by_kinds(&[2005, 7, 2006], trusted_scrapers, |kind, raw| {
        let Ok(ev) = serde_json::from_str::<Event>(raw) else {
            return;
        };
        match kind {
            2005 => {
                let Some(key) = tracker_scrape_key(&ev) else {
                    return;
                };
                if health_by_pair.contains(&key) {
                    return;
                }
                if !trusted_scrapers.is_empty()
                    && !trusted_scrapers.contains(&ev.pubkey.to_ascii_lowercase())
                {
                    return;
                }
                health_by_pair.insert(key);
                if let Some((h, live)) = parse_stored_health(&ev) {
                    let should_update = match health_by_hash.get(&h) {
                        None => true,
                        Some(prev) => ev.created_at > prev.scraped_at,
                    };
                    if should_update {
                        health_by_hash.insert(h.clone(), live);
                        health_event_id_by_hash.insert(h, ev.id.clone());
                    }
                }
            }
            7 => {
                if ev.content.trim() == "-" {
                    return;
                }
                let Some(x) = ev
                    .tags
                    .iter()
                    .find(|t| t.first().map(|s| s.as_str()) == Some("x"))
                    .and_then(|t| t.get(1))
                    .map(|s| s.trim().to_ascii_lowercase())
                else {
                    return;
                };
                if is_hex_40_or_64(&x) {
                    like_pubkeys_by_hash
                        .entry(x)
                        .or_default()
                        .insert(ev.pubkey.clone());
                }
            }
            2006 => {
                let Some(parsed_patch) = parse_weight_patch_event_with_opts(&ev, false) else {
                    return;
                };
                patch_raw_strings.push(raw.to_string());
                if let Some(ref bh) = parsed_patch.base_info_hash_hex {
                    patch_ids_by_hash
                        .entry(bh.to_ascii_lowercase())
                        .or_default()
                        .push(ev.id.clone());
                }
                patch_ids_by_base
                    .entry(parsed_patch.base_model_id.to_ascii_lowercase())
                    .or_default()
                    .push(ev.id.clone());
            }
            _ => {}
        }
    })?;

    let likes_by_hash: HashMap<String, usize> = like_pubkeys_by_hash
        .into_iter()
        .map(|(h, set)| (h, set.len()))
        .collect();

    // Pass 2: Stream `kind:2003` ONE row at a time (zero `Vec<Event>` / `Vec<ParsedModelFile>` retained).
    let mut seen_model_hash: HashSet<String> = HashSet::new();
    let mut model_lookup: HashMap<String, ModelLookupMeta> = HashMap::new();
    let mut hf_likes_by_hash: HashMap<String, u64> = HashMap::new();
    let mut trending_by_hash: HashMap<String, f64> = HashMap::new();
    let mut archives: Vec<ArchiveSummary> = Vec::new();

    let mut models_count = 0usize;
    let mut datasets_count = 0usize;
    let mut total_bytes = 0u64;
    let mut total_seeders = 0i64;
    let mut total_leechers = 0i64;
    let mut endangered = 0usize;
    let mut verified_count = 0usize;

    store.stream_view_events_by_kinds(&[2003], trusted_scrapers, |_kind, raw| {
        if archives.len() >= 20_000 {
            return;
        }
        let Ok(ev) = serde_json::from_str::<Event>(raw) else {
            return;
        };
        let Some(m) = parse_model_event_with_opts(&ev, false) else {
            return;
        };
        let h = m.info_hash_hex.to_ascii_lowercase();
        if !seen_model_hash.insert(h.clone()) {
            return;
        }

        let meta = ModelLookupMeta {
            model_event_id: ev.id.clone(),
            x_tag: h.clone(),
            d_tag_lower: m.model_id.to_ascii_lowercase(),
        };
        model_lookup.insert(h.clone(), meta.clone());
        if let Some(ref v2) = m.info_hash_v2 {
            model_lookup.insert(v2.to_ascii_lowercase(), meta.clone());
        }
        if let Some(ref oap) = m.oap_content_id {
            model_lookup
                .entry(oap.to_ascii_lowercase())
                .or_insert(meta);
        }

        let live = health_by_hash.get(&h);
        let seeders = live.map(|l| l.seeders).unwrap_or(0);
        let leechers = live.map(|l| l.leechers).unwrap_or(0);
        let likes = likes_by_hash.get(&h).copied().unwrap_or(0);
        let type_str = match m.model_type {
            ModelType::Dataset => "dataset",
            ModelType::Model => "model",
        };
        let lower_id = m.model_id.to_ascii_lowercase();
        let hf_entry = hf_metrics
            .get(&format!("{type_str}:{lower_id}"))
            .or_else(|| hf_metrics.get(&lower_id));
        let hf_likes = hf_entry.map(|e| e.likes).unwrap_or(0);
        let trending_score = hf_entry.and_then(|e| e.trending_score).unwrap_or(0.0);
        if hf_likes > 0 {
            hf_likes_by_hash.insert(h.clone(), hf_likes);
        }
        if trending_score > 0.0 {
            trending_by_hash.insert(h.clone(), trending_score);
        }
        let hashes_published = !m.files.is_empty() && m.files.iter().all(|f| f.sha256.is_some());
        let has_pickle = m.files.iter().any(|f| is_pickle_file_path(&f.name))
            || m.formats.iter().any(|fmt| {
                matches!(
                    fmt.to_ascii_lowercase().as_str(),
                    "pickle" | "pytorch" | "ckpt" | "bin"
                )
            });
        if m.model_type == ModelType::Dataset {
            datasets_count += 1;
        } else {
            models_count += 1;
        }
        total_bytes = total_bytes.saturating_add(m.total_size);
        total_seeders += seeders;
        total_leechers += leechers;
        if seeders < 3 {
            endangered += 1;
        }
        if hashes_published {
            verified_count += 1;
        }
        let rev_arg = m
            .revision
            .as_deref()
            .map(|r| format!(" --revision {}", shell_quote(r)))
            .unwrap_or_default();
        let pull_cmd = format!("nf pull {}{rev_arg} --seed", shell_quote(&m.model_id));
        let url = format!("https://nostrface.co/model/{}", m.info_hash_hex);

        archives.push(ArchiveSummary {
            model_id: m.model_id,
            title: m.title,
            model_type: type_str,
            info_hash_hex: m.info_hash_hex,
            info_hash_v2: m.info_hash_v2,
            oap_content_id: m.oap_content_id,
            total_size: m.total_size,
            formats: m.formats,
            license: m.license,
            architecture: m.architecture,
            quantization: m.quantization,
            params: m.params,
            base_model: m.base_model,
            revision: m.revision,
            upstream: m.upstream,
            pubkey: ev.pubkey,
            event_id: ev.id,
            hashes_published,
            has_pickle,
            files_count: m.files.len(),
            ipfs_cids: if m.ipfs_cids.is_empty() {
                None
            } else {
                Some(m.ipfs_cids)
            },
            seeders,
            leechers,
            likes,
            hf_likes,
            trending_score,
            completed: live.and_then(|l| l.completed),
            scraped_at: live.map(|l| l.scraped_at),
            health_pubkey: live.map(|l| l.pubkey.clone()),
            pull_cmd,
            url,
            created_at: ev.created_at,
        });
    })?;

    let mut top_indices: Vec<usize> = (0..archives.len()).collect();
    top_indices.sort_by(|&ia, &ib| {
        archives[ib]
            .seeders
            .cmp(&archives[ia].seeders)
            .then_with(|| archives[ib].created_at.cmp(&archives[ia].created_at))
    });
    top_indices.truncate(30);
    let top_refs: Vec<&ArchiveSummary> = top_indices.iter().map(|&idx| &archives[idx]).collect();

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct StatsResponse<'a> {
        generated_at: i64,
        total_archives: usize,
        models: usize,
        datasets: usize,
        total_bytes: u64,
        seeders: i64,
        leechers: i64,
        endangered: usize,
        verified_count: usize,
        top_archives: &'a [&'a ArchiveSummary],
        archives: &'a [ArchiveSummary],
    }

    let mut stats_gz = GzEncoder::new(Vec::with_capacity(512 * 1024), Compression::fast());
    let _ = serde_json::to_writer(
        &mut stats_gz,
        &StatsResponse {
            generated_at,
            total_archives: archives.len(),
            models: models_count,
            datasets: datasets_count,
            total_bytes,
            seeders: total_seeders,
            leechers: total_leechers,
            endangered,
            verified_count,
            top_archives: &top_refs,
            archives: &archives,
        },
    );
    drop(top_refs);
    drop(top_indices);
    let stats_view = EncodedJsonView::from_gzip_only(stats_gz.finish().unwrap_or_default());

    let mut pubkey_index: HashMap<String, i64> = HashMap::new();
    let mut pubkeys_vec: Vec<String> = Vec::new();
    let mut intern_pk = |pk: Option<&str>| -> i64 {
        let Some(s) = pk.filter(|x| !x.is_empty()) else {
            return -1;
        };
        if let Some(&idx) = pubkey_index.get(s) {
            return idx;
        }
        let idx = pubkeys_vec.len() as i64;
        pubkeys_vec.push(s.to_string());
        pubkey_index.insert(s.to_string(), idx);
        idx
    };

    enum UpstreamCode<'a> {
        None,
        StandardHf,
        Custom(&'a str),
    }
    impl Serialize for UpstreamCode<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            match self {
                Self::None => s.serialize_none(),
                Self::StandardHf => s.serialize_i64(0),
                Self::Custom(u) => s.serialize_str(u),
            }
        }
    }

    struct CompactRow<'a> {
        a: &'a ArchiveSummary,
        pk_idx: i64,
        health_pk_idx: i64,
        upstream: UpstreamCode<'a>,
    }
    impl Serialize for CompactRow<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(Some(28))?;
            seq.serialize_element(&self.a.model_id)?;
            if self.a.title == self.a.model_id {
                seq.serialize_element(&Option::<&str>::None)?;
            } else {
                seq.serialize_element(&self.a.title)?;
            }
            seq.serialize_element(&(if self.a.model_type == "dataset" { 1u8 } else { 0u8 }))?;
            seq.serialize_element(&self.a.info_hash_hex)?;
            seq.serialize_element(&self.a.info_hash_v2)?;
            seq.serialize_element(&self.a.oap_content_id)?;
            seq.serialize_element(&self.a.total_size)?;
            seq.serialize_element(&self.a.formats)?;
            seq.serialize_element(&self.a.license)?;
            seq.serialize_element(&self.a.architecture)?;
            seq.serialize_element(&self.a.quantization)?;
            seq.serialize_element(&self.a.params)?;
            seq.serialize_element(&self.a.base_model)?;
            seq.serialize_element(&self.a.revision)?;
            seq.serialize_element(&self.upstream)?;
            seq.serialize_element(&self.pk_idx)?;
            seq.serialize_element(&(if self.a.hashes_published { 1u8 } else { 0u8 }))?;
            seq.serialize_element(&self.a.files_count)?;
            seq.serialize_element(&self.a.ipfs_cids)?;
            seq.serialize_element(&self.a.seeders)?;
            seq.serialize_element(&self.a.leechers)?;
            seq.serialize_element(&self.a.completed)?;
            seq.serialize_element(&self.a.scraped_at)?;
            seq.serialize_element(&self.health_pk_idx)?;
            seq.serialize_element(&self.a.created_at)?;
            seq.serialize_element(&self.a.likes)?;
            seq.serialize_element(&self.a.hf_likes)?;
            if self.a.trending_score.fract() == 0.0 {
                seq.serialize_element(&(self.a.trending_score as i64))?;
            } else {
                seq.serialize_element(&self.a.trending_score)?;
            }
            seq.end()
        }
    }

    let mut compact_rows: Vec<CompactRow<'_>> = Vec::with_capacity(archives.len());
    for a in &archives {
        let std_hf = if a.model_type == "dataset" {
            format!("https://huggingface.co/datasets/{}", a.model_id)
        } else {
            format!("https://huggingface.co/{}", a.model_id)
        };
        let upstream = match a.upstream.as_deref() {
            None => UpstreamCode::None,
            Some(u) if u == std_hf => UpstreamCode::StandardHf,
            Some(u) => UpstreamCode::Custom(u),
        };
        let pk_idx = intern_pk(Some(a.pubkey.as_str()));
        let health_pk_idx = intern_pk(a.health_pubkey.as_deref());
        compact_rows.push(CompactRow {
            a,
            pk_idx,
            health_pk_idx,
            upstream,
        });
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct CatalogIndexResponse<'a> {
        v: u8,
        generated_at: i64,
        total_archives: usize,
        models: usize,
        datasets: usize,
        total_bytes: u64,
        seeders: i64,
        leechers: i64,
        endangered: usize,
        verified_count: usize,
        pubkeys: &'a [String],
        rows: &'a [CompactRow<'a>],
    }

    let catalog_index_bytes = serde_json::to_vec(&CatalogIndexResponse {
        v: 2,
        generated_at,
        total_archives: archives.len(),
        models: models_count,
        datasets: datasets_count,
        total_bytes,
        seeders: total_seeders,
        leechers: total_leechers,
        endangered,
        verified_count,
        pubkeys: &pubkeys_vec,
        rows: &compact_rows,
    })
    .unwrap_or_default();
    drop(compact_rows);
    drop(archives);
    let catalog_index_view = EncodedJsonView::from_plain_vec(catalog_index_bytes, true);

    let mut patches_buf = Vec::new();
    let _ = write!(
        patches_buf,
        "{{\"generatedAt\":{generated_at},\"totalPatches\":{},\"patches\":[",
        patch_raw_strings.len()
    );
    for (i, pr) in patch_raw_strings.iter().enumerate() {
        if i > 0 {
            patches_buf.push(b',');
        }
        patches_buf.extend_from_slice(pr.as_bytes());
    }
    patches_buf.extend_from_slice(b"]}");
    drop(patch_raw_strings);
    let patches_view = EncodedJsonView::from_plain_vec(patches_buf, true);

    Ok(BuiltViews {
        stats: stats_view,
        catalog_index: catalog_index_view,
        patches: patches_view,
        model_lookup,
        health_event_id_by_hash,
        likes_by_hash,
        hf_likes_by_hash,
        trending_by_hash,
        patch_ids_by_hash,
        patch_ids_by_base,
    })
}

/// Stream-build `/snapshot.json` straight into `GzEncoder` on-demand (for mirror bootstrap / Tor SSR),
/// keeping it completely out of the frequent `/catalog-index.json` SWR loop.
pub fn build_snapshot_from_store(
    store: &RelayStore,
    trusted_scrapers: &HashSet<String>,
) -> Result<EncodedJsonView, String> {
    let generated_at = now_secs();
    let mut snap_gz = GzEncoder::new(Vec::with_capacity(8 * 1024 * 1024), Compression::fast());
    let _ = write!(snap_gz, "{{\"generatedAt\":{generated_at},\"models\":[");

    let mut first_model = true;
    let mut seen_model_hash: HashSet<String> = HashSet::new();
    let mut count = 0usize;
    store.stream_view_events_by_kinds(&[2003], trusted_scrapers, |_kind, raw| {
        if count >= 20_000 {
            return;
        }
        let Ok(ev) = serde_json::from_str::<Event>(raw) else {
            return;
        };
        let Some(m) = parse_model_event_with_opts(&ev, false) else {
            return;
        };
        if !seen_model_hash.insert(m.info_hash_hex.to_ascii_lowercase()) {
            return;
        }
        if !first_model {
            let _ = snap_gz.write_all(b",");
        }
        first_model = false;
        count += 1;
        let _ = snap_gz.write_all(raw.as_bytes());
    })?;

    let _ = snap_gz.write_all(b"],\"health\":[");
    let mut first_health = true;
    let mut health_by_pair: HashSet<String> = HashSet::new();
    store.stream_view_events_by_kinds(&[2005], trusted_scrapers, |_kind, raw| {
        let Ok(ev) = serde_json::from_str::<Event>(raw) else {
            return;
        };
        let Some(key) = tracker_scrape_key(&ev) else {
            return;
        };
        if !trusted_scrapers.is_empty()
            && !trusted_scrapers.contains(&ev.pubkey.to_ascii_lowercase())
        {
            return;
        }
        if !health_by_pair.insert(key) {
            return;
        }
        if !first_health {
            let _ = snap_gz.write_all(b",");
        }
        first_health = false;
        let _ = snap_gz.write_all(raw.as_bytes());
    })?;

    let _ = snap_gz.write_all(b"]}");
    let gz_bytes = snap_gz.finish().unwrap_or_default();
    Ok(EncodedJsonView::from_gzip_only(gz_bytes))
}

fn empty_built_views() -> Arc<BuiltViews> {
    Arc::new(BuiltViews {
        stats: EncodedJsonView::from_plain_vec(
            b"{\"generatedAt\":0,\"totalArchives\":0,\"models\":0,\"datasets\":0,\"totalBytes\":0,\"seeders\":0,\"leechers\":0,\"endangered\":0,\"verifiedCount\":0,\"topArchives\":[],\"archives\":[]}".to_vec(),
            false,
        ),
        catalog_index: EncodedJsonView::from_plain_vec(
            b"{\"v\":2,\"generatedAt\":0,\"totalArchives\":0,\"models\":0,\"datasets\":0,\"totalBytes\":0,\"seeders\":0,\"leechers\":0,\"endangered\":0,\"verifiedCount\":0,\"pubkeys\":[],\"rows\":[]}".to_vec(),
            true,
        ),
        patches: EncodedJsonView::from_plain_vec(
            b"{\"generatedAt\":0,\"totalPatches\":0,\"patches\":[]}".to_vec(),
            true,
        ),
        model_lookup: HashMap::new(),
        health_event_id_by_hash: HashMap::new(),
        likes_by_hash: HashMap::new(),
        hf_likes_by_hash: HashMap::new(),
        trending_by_hash: HashMap::new(),
        patch_ids_by_hash: HashMap::new(),
        patch_ids_by_base: HashMap::new(),
    })
}

const SNAPSHOT_TTL: Duration = Duration::from_secs(120);
const HF_MTIME_CHECK_INTERVAL: Duration = Duration::from_secs(15);

struct CachedViewsState {
    built: Arc<BuiltViews>,
    warmed: bool,
    hf_mtime_ns: Option<u128>,
    last_hf_check: Option<Instant>,
    dirty: bool,
    rebuilding: bool,
    last_built: Option<Instant>,
}

pub struct ViewsCache {
    trusted_scrapers: HashSet<String>,
    state: Mutex<CachedViewsState>,
    snapshot_cache: Mutex<Option<(Instant, Arc<EncodedJsonView>)>>,
    snapshot_build_lock: tokio::sync::Mutex<()>,
}

impl ViewsCache {
    pub fn new(trusted_scrapers: HashSet<String>) -> Self {
        Self {
            trusted_scrapers,
            state: Mutex::new(CachedViewsState {
                built: empty_built_views(),
                warmed: false,
                hf_mtime_ns: None,
                last_hf_check: None,
                dirty: true,
                rebuilding: false,
                last_built: None,
            }),
            snapshot_cache: Mutex::new(None),
            snapshot_build_lock: tokio::sync::Mutex::new(()),
        }
    }

    pub fn mark_dirty(&self) {
        {
            let mut guard = self.state.lock().unwrap();
            guard.dirty = true;
        }
        // Invalidate snapshot TTL only when dirty; next `/snapshot.json` rebuilds lazily
        let mut snap_guard = self.snapshot_cache.lock().unwrap();
        *snap_guard = None;
    }

    /// Synchronous warm at startup (called inside `spawn_blocking` before TCP bind).
    pub fn warm_sync(&self, store: &RelayStore, hf_reader: &HfMetricsReader) -> Arc<BuiltViews> {
        let hf = hf_reader.read();
        {
            let mut guard = self.state.lock().unwrap();
            guard.dirty = false;
            guard.rebuilding = true;
        }
        let res = build_views_from_store(store, &self.trusted_scrapers, &hf.by_model_id);
        let mut guard = self.state.lock().unwrap();
        guard.rebuilding = false;
        let now = Instant::now();
        guard.last_hf_check = Some(now);
        match res {
            Ok(built) => {
                let arc = Arc::new(built);
                guard.built = arc.clone();
                guard.warmed = true;
                guard.hf_mtime_ns = hf.mtime_ns;
                guard.last_built = Some(now);
                arc
            }
            Err(e) => {
                eprintln!("[nf-relay] warning warming HTTP views: {e}");
                guard.warmed = true;
                guard.built.clone()
            }
        }
    }

    /// True Stale-While-Revalidate (SWR) view lookup:
    /// - Returns the current `Arc<BuiltViews>` in O(1) (<0.05ms) without EVER blocking Tokio workers!
    /// - If `dirty` (or `hf-metrics.json` mtime changed), spawns at most ONE background
    ///   `spawn_blocking` revalidation task coalesced by `VIEW_REBUILD_COALESCE` (`1.5s`).
    pub fn get_swr<F>(&self, spawn_revalidate: F, hf_reader: &HfMetricsReader) -> Arc<BuiltViews>
    where
        F: FnOnce(Duration),
    {
        let mut should_check_hf = false;
        {
            let guard = self.state.lock().unwrap();
            if guard
                .last_hf_check
                .map(|t| t.elapsed() >= HF_MTIME_CHECK_INTERVAL)
                .unwrap_or(true)
            {
                should_check_hf = true;
            }
        }
        if should_check_hf {
            let hf_mtime = hf_reader.peek_mtime_ns();
            let mut guard = self.state.lock().unwrap();
            guard.last_hf_check = Some(Instant::now());
            if guard.hf_mtime_ns != hf_mtime {
                guard.dirty = true;
            }
        }

        let mut guard = self.state.lock().unwrap();
        let current = guard.built.clone();
        if guard.dirty && !guard.rebuilding {
            guard.rebuilding = true;
            let delay = match guard.last_built {
                Some(last) => VIEW_REBUILD_COALESCE.saturating_sub(last.elapsed()),
                None => Duration::ZERO,
            };
            drop(guard);
            spawn_revalidate(delay);
        }
        current
    }

    /// Runs inside the background SWR task to rebuild and atomically swap `BuiltViews`.
    /// Returns `true` if new events arrived while rebuilding so a coalesced follow-up pass is needed.
    pub fn run_background_revalidate(&self, store: &RelayStore, hf_reader: &HfMetricsReader) -> bool {
        let hf = hf_reader.read();
        {
            let mut guard = self.state.lock().unwrap();
            guard.dirty = false;
        }
        match build_views_from_store(store, &self.trusted_scrapers, &hf.by_model_id) {
            Ok(built) => {
                let mut guard = self.state.lock().unwrap();
                guard.built = Arc::new(built);
                guard.warmed = true;
                guard.hf_mtime_ns = hf.mtime_ns;
                guard.last_hf_check = Some(Instant::now());
                guard.last_built = Some(Instant::now());
                if guard.dirty {
                    // Keep `rebuilding = true` so the caller loops after VIEW_REBUILD_COALESCE
                    true
                } else {
                    guard.rebuilding = false;
                    false
                }
            }
            Err(e) => {
                eprintln!("[nf-relay] warning revalidating HTTP views: {e}");
                let mut guard = self.state.lock().unwrap();
                guard.rebuilding = false;
                false
            }
        }
    }

    /// Lazy singleflight `/snapshot.json` builder running strictly on `spawn_blocking`.
    pub async fn get_snapshot_async(&self, store_arc: Arc<crate::server::AppState>) -> Arc<EncodedJsonView> {
        {
            let guard = self.snapshot_cache.lock().unwrap();
            if let Some((built_at, ref view)) = *guard {
                if built_at.elapsed() < SNAPSHOT_TTL {
                    return view.clone();
                }
            }
        }
        let _singleflight = self.snapshot_build_lock.lock().await;
        {
            let guard = self.snapshot_cache.lock().unwrap();
            if let Some((built_at, ref view)) = *guard {
                if built_at.elapsed() < SNAPSHOT_TTL {
                    return view.clone();
                }
            }
        }
        let trusted = self.trusted_scrapers.clone();
        let st = store_arc.clone();
        let built = tokio::task::spawn_blocking(move || build_snapshot_from_store(&st.store, &trusted))
            .await
            .ok()
            .and_then(|r| r.ok())
            .map(Arc::new)
            .unwrap_or_else(|| {
                Arc::new(EncodedJsonView::from_plain_vec(
                    b"{\"generatedAt\":0,\"models\":[],\"health\":[]}".to_vec(),
                    false,
                ))
            });
        let mut guard = self.snapshot_cache.lock().unwrap();
        *guard = Some((Instant::now(), built.clone()));
        built
    }
}

#[cfg(test)]
mod tests {
    use super::is_pickle_file_path;

    #[test]
    fn detects_pickle_and_compressed_pickle_filenames() {
        assert!(is_pickle_file_path("bios_dev.pkl"));
        assert!(is_pickle_file_path("data/train.pickle"));
        assert!(is_pickle_file_path("pytorch_model-00001-of-00002.bin"));
        assert!(is_pickle_file_path("frontend/assets/en_pos.bin.gz"));
        assert!(is_pickle_file_path("weights/model.ckpt.zst"));
        assert!(is_pickle_file_path("adapter.pt"));
        assert!(is_pickle_file_path("checkpoint.pth"));
        assert!(is_pickle_file_path("clf.joblib"));
        assert!(is_pickle_file_path("state.dill"));
        assert!(!is_pickle_file_path("model-00001-of-00004.safetensors"));
        assert!(!is_pickle_file_path("Qwen4-35B-Q4_K_M.gguf"));
        assert!(!is_pickle_file_path("edit/directions.npz"));
        assert!(!is_pickle_file_path("data/train-00000.parquet"));
    }
}
