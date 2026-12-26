//! Hot-reloading sidecar readers for `oap-bitcoin/lineage-state.json` and `hf-metrics.json`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use serde_json::{json, Value};

use crate::policy::is_hex_len;

const DEFAULT_OAP_NAMESPACE: &str = "oap-ns:nostrface.co";
const DEFAULT_OAP_NAMESPACE_HEX: &str = "c1930f20a2b661dd";

pub fn pre_genesis_lineage_json() -> String {
    serde_json::to_string(&json!({
        "schema": "oap.bitcoin-lineage@0.6",
        "status": "pre_genesis",
        "network": "mainnet",
        "namespace": DEFAULT_OAP_NAMESPACE,
        "namespaceHex": DEFAULT_OAP_NAMESPACE_HEX,
        "batonVout": 1,
        "genesisTxid": null,
        "authorityId": null,
        "latestSequence": null,
        "latestMode": null,
        "latestCheckpointId": null,
        "latestTxid": null,
        "latestBtih": null,
        "latestIpfsCarRootCid": null,
        "activeCatalogObjects": null,
        "itemCount": null,
        "cborBytes": null,
        "catalogSuperRootBlake3": null,
        "commitmentDigestBlake3": null,
        "opReturnHex": null,
        "updatedAt": null,
        "history": [],
    }))
    .expect("pre_genesis json serializes")
}

fn str_or_null(v: Option<&Value>) -> Option<String> {
    v.and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn num_or_null(v: Option<&Value>) -> Option<Value> {
    let n = v.and_then(|x| x.as_f64())?;
    if !n.is_finite() {
        return None;
    }
    v.cloned()
}

pub fn sanitize_public_lineage_json(raw: &Value) -> Option<String> {
    let obj = raw.as_object()?;
    let genesis_txid = obj
        .get("genesisTxid")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_hex_len(s, 64))?;
    let latest_txid = obj
        .get("latestTxid")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_hex_len(s, 64))
        .unwrap_or_else(|| genesis_txid.clone());

    let history: Vec<Value> = obj
        .get("history")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    let h = item.as_object()?;
                    let txid = h
                        .get("txid")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| is_hex_len(s, 64))?;
                    let seq = h.get("sequence").and_then(|v| v.as_i64()).unwrap_or(0);
                    let prev_txid = h
                        .get("prevAnchorTxid")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| is_hex_len(s, 64));
                    let btih = h
                        .get("btih")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| is_hex_len(s, 40));
                    let op_ret = h
                        .get("opReturnHex")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| {
                            (112..=160).contains(&s.len())
                                && s.bytes().all(|b| b.is_ascii_hexdigit())
                        });
                    Some(json!({
                        "sequence": seq,
                        "mode": str_or_null(h.get("mode")).unwrap_or_else(|| "full".into()),
                        "txid": txid,
                        "prevAnchorTxid": prev_txid,
                        "batonVout": 1,
                        "batonReset": h.get("batonReset").and_then(|v| v.as_bool()).unwrap_or(false),
                        "checkpointId": str_or_null(h.get("checkpointId")),
                        "btih": btih,
                        "ipfsCarRootCid": str_or_null(h.get("ipfsCarRootCid")),
                        "itemCount": num_or_null(h.get("itemCount")),
                        "activeCatalogObjects": num_or_null(h.get("activeCatalogObjects")),
                        "cborBytes": num_or_null(h.get("cborBytes")),
                        "catalogSuperRootBlake3": str_or_null(h.get("catalogSuperRootBlake3")),
                        "commitmentDigestBlake3": str_or_null(h.get("commitmentDigestBlake3")),
                        "opReturnHex": op_ret,
                        "anchoredAt": str_or_null(h.get("anchoredAt")),
                    }))
                })
                .take(25)
                .collect()
        })
        .unwrap_or_default();

    let ns_hex = obj
        .get("namespaceHex")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_hex_len(s, 16))
        .unwrap_or_else(|| DEFAULT_OAP_NAMESPACE_HEX.into());
    let genesis_btih = obj
        .get("genesisBtih")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_hex_len(s, 40));
    let latest_btih = obj
        .get("latestBtih")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_hex_len(s, 40));
    let prev_anchor = obj
        .get("prevAnchorTxid")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| is_hex_len(s, 64));
    let op_return = obj
        .get("opReturnHex")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            (112..=160).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
        });

    serde_json::to_string(&json!({
        "schema": "oap.bitcoin-lineage@0.6",
        "status": "active",
        "network": str_or_null(obj.get("network")).unwrap_or_else(|| "mainnet".into()),
        "namespace": str_or_null(obj.get("namespace")).unwrap_or_else(|| DEFAULT_OAP_NAMESPACE.into()),
        "namespaceHex": ns_hex,
        "authorityId": str_or_null(obj.get("authorityId")),
        "genesisTxid": genesis_txid,
        "genesisBtih": genesis_btih,
        "genesisCheckpointId": str_or_null(obj.get("genesisCheckpointId")),
        "genesisAnchoredAt": str_or_null(obj.get("genesisAnchoredAt")),
        "latestSequence": num_or_null(obj.get("latestSequence")).unwrap_or_else(|| json!(0)),
        "latestMode": str_or_null(obj.get("latestMode")).unwrap_or_else(|| "full".into()),
        "latestCheckpointId": str_or_null(obj.get("latestCheckpointId")),
        "latestTxid": latest_txid,
        "latestBtih": latest_btih,
        "latestBtmh": str_or_null(obj.get("latestBtmh")),
        "latestMagnetUri": str_or_null(obj.get("latestMagnetUri")),
        "latestIpfsCarRootCid": str_or_null(obj.get("latestIpfsCarRootCid")),
        "prevAnchorTxid": prev_anchor,
        "batonVout": 1,
        "batonReset": obj.get("batonReset").and_then(|v| v.as_bool()).unwrap_or(false),
        "activeCatalogObjects": num_or_null(obj.get("activeCatalogObjects")),
        "itemCount": num_or_null(obj.get("itemCount")),
        "cborBytes": num_or_null(obj.get("cborBytes")),
        "catalogSuperRootBlake3": str_or_null(obj.get("catalogSuperRootBlake3")),
        "catalogSuperRootSha3_256": str_or_null(obj.get("catalogSuperRootSha3_256")),
        "commitmentDigestBlake3": str_or_null(obj.get("commitmentDigestBlake3")),
        "opReturnHex": op_return,
        "updatedAt": str_or_null(obj.get("updatedAt")),
        "history": history,
    }))
    .ok()
}

fn file_mtime_ns(path: &Path) -> Option<u128> {
    let md = fs::metadata(path).ok()?;
    let mtime = md.modified().ok()?;
    mtime.duration_since(UNIX_EPOCH).ok().map(|d| d.as_nanos())
}

pub struct LineageReader {
    path: Option<PathBuf>,
    state: Mutex<(Option<u128>, String)>,
}

impl LineageReader {
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            state: Mutex::new((None, pre_genesis_lineage_json())),
        }
    }

    pub fn read_json(&self) -> String {
        let Some(ref p) = self.path else {
            return pre_genesis_lineage_json();
        };
        let mut guard = self.state.lock().unwrap();
        let Some(mtime) = file_mtime_ns(p) else {
            guard.0 = None;
            guard.1 = pre_genesis_lineage_json();
            return guard.1.clone();
        };
        if guard.0 == Some(mtime) {
            return guard.1.clone();
        }
        let body = fs::read_to_string(p)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| sanitize_public_lineage_json(&v))
            .unwrap_or_else(pre_genesis_lineage_json);
        guard.0 = Some(mtime);
        guard.1 = body.clone();
        body
    }
}

#[derive(Debug, Clone, Default)]
pub struct HfMetricEntry {
    pub likes: u64,
    pub downloads: Option<u64>,
    pub trending_score: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct HfMetricsSnapshot {
    pub mtime_ns: Option<u128>,
    pub raw_json: String,
    pub by_model_id: HashMap<String, HfMetricEntry>,
}

impl Default for HfMetricsSnapshot {
    fn default() -> Self {
        Self {
            mtime_ns: None,
            raw_json: r#"{"updatedAt":0,"metrics":{}}"#.to_string(),
            by_model_id: HashMap::new(),
        }
    }
}

pub struct HfMetricsReader {
    path: Option<PathBuf>,
    cached: Mutex<HfMetricsSnapshot>,
}

impl HfMetricsReader {
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            cached: Mutex::new(HfMetricsSnapshot::default()),
        }
    }

    pub fn peek_mtime_ns(&self) -> Option<u128> {
        self.path.as_deref().and_then(file_mtime_ns)
    }

    pub fn read(&self) -> HfMetricsSnapshot {
        let Some(ref p) = self.path else {
            return HfMetricsSnapshot::default();
        };
        let mut guard = self.cached.lock().unwrap();
        let Some(mtime) = file_mtime_ns(p) else {
            if guard.mtime_ns.is_some() {
                *guard = HfMetricsSnapshot::default();
            }
            return guard.clone();
        };
        if guard.mtime_ns == Some(mtime) {
            return guard.clone();
        }
        let Ok(raw_text) = fs::read_to_string(p) else {
            return guard.clone();
        };
        let Ok(parsed) = serde_json::from_str::<Value>(&raw_text) else {
            return guard.clone();
        };
        let mut by_model_id = HashMap::new();
        if let Some(metrics) = parsed.get("metrics").and_then(|v| v.as_object()) {
            for (k, v) in metrics {
                let key = k.trim().to_ascii_lowercase();
                if key.is_empty() {
                    continue;
                }
                if let Some(n) = v.as_f64() {
                    if n.is_finite() && n >= 0.0 {
                        by_model_id.insert(
                            key,
                            HfMetricEntry {
                                likes: n.floor() as u64,
                                downloads: None,
                                trending_score: None,
                            },
                        );
                    }
                } else if let Some(obj) = v.as_object() {
                    let likes = obj
                        .get("likes")
                        .and_then(|x| x.as_f64())
                        .filter(|x| x.is_finite() && *x >= 0.0)
                        .map(|x| x.floor() as u64)
                        .unwrap_or(0);
                    let downloads = obj
                        .get("downloads")
                        .and_then(|x| x.as_f64())
                        .filter(|x| x.is_finite() && *x >= 0.0)
                        .map(|x| x.floor() as u64);
                    let trending_score = obj
                        .get("trendingScore")
                        .and_then(|x| x.as_f64())
                        .filter(|x| x.is_finite() && *x > 0.0)
                        .map(|x| (x * 10.0).round() / 10.0);
                    by_model_id.insert(
                        key,
                        HfMetricEntry {
                            likes,
                            downloads,
                            trending_score,
                        },
                    );
                }
            }
        }
        *guard = HfMetricsSnapshot {
            mtime_ns: Some(mtime),
            raw_json: raw_text,
            by_model_id,
        };
        guard.clone()
    }
}
