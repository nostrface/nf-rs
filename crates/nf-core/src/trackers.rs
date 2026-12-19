//! Default public BitTorrent trackers, Rust parity of
//! `packages/core/src/trackers.ts`.

pub const DEFAULT_TRACKERS: &[&str] = &[
    "udp://tracker.nostrface.co:6969/announce",
    "udp://tracker.opentrackr.org:1337/announce",
    "udp://open.stealth.si:80/announce",
    "udp://tracker.torrent.eu.org:451/announce",
    "udp://exodus.desync.com:6969/announce",
];

#[derive(Debug, Default)]
pub struct ResolveTrackersOptions {
    /// explicit trackers (e.g. repeatable `--tracker`)
    pub trackers: Vec<String>,
    /// drop DEFAULT_TRACKERS (e.g. `--no-default-trackers`)
    pub no_default_trackers: bool,
}

/// Explicit trackers first, then the defaults (unless disabled);
/// de-duplicated, order-preserving, blank entries dropped.
pub fn resolve_trackers(options: &ResolveTrackersOptions) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let add = |t: &str, out: &mut Vec<String>, seen: &mut Vec<String>| {
        let s = t.trim();
        if s.is_empty() || seen.iter().any(|x| x == s) {
            return;
        }
        seen.push(s.to_string());
        out.push(s.to_string());
    };
    for t in &options.trackers {
        add(t, &mut out, &mut seen);
    }
    if !options.no_default_trackers {
        for t in DEFAULT_TRACKERS {
            add(t, &mut out, &mut seen);
        }
    }
    out
}