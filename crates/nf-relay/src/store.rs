//! SQLite WAL event storage, streaming `events.json` (+ `.wal`) auto-migration,
//! NIP-09 deletion, per-bucket retention trimming, and indexed `REQ` queries.

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use nf_core::{verify_event, Event};
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use serde_json::Value;

use crate::policy::{
    affects_http_views, is_allowed_stored_kind, is_ephemeral_kind, is_participant_kind,
    is_valid_nip59_gift_wrap, matches_filter, max_event_bytes_for_kind, replacement_key,
    retention_group, validate_stored_event_structure, RetentionGroup, DELETION_KIND,
    MAX_FILTER_ARRAY_LEN, MAX_FUTURE_SKEW_SEC, MAX_PAYLOAD_BYTES, MAX_REQ_LIMIT,
};

const MAX_JSON_OBJECT_STREAM_BYTES: usize = MAX_PAYLOAD_BYTES * 2;

#[derive(Debug, Clone)]
pub enum IngestOutcome {
    /// Accepted and persisted to SQLite (`affects_views` indicates HTTP cache invalidation).
    Stored { affects_views: bool },
    /// Duplicate event already present in SQLite (or older than existing `rep_key`).
    Duplicate,
    /// Ephemeral `20000..30000` event: verified, fan out to live WS subscribers, not persisted.
    Ephemeral,
    /// Rejected (`OK <id> false <reason>`).
    Rejected(String),
}

pub struct RelayStore {
    db_path: Option<PathBuf>,
    chat_limit: Option<usize>,
    writer: Mutex<StoreWriter>,
}

struct StoreWriter {
    conn: Connection,
    known_participants: HashSet<String>,
}

/// Resolve `--data` path into `(sqlite_db_path, optional_legacy_json_path)`.
/// Supports both `--data=/path/events.db` and legacy `--data=/path/events.json`
/// (creating `/path/events.db` beside `events.json` and auto-migrating on first boot).
pub fn resolve_data_paths(raw_data_path: Option<&Path>) -> (Option<PathBuf>, Option<PathBuf>) {
    let Some(p) = raw_data_path else {
        return (None, None);
    };
    let ext = p
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    if ext.as_deref() == Some("json") {
        let mut db = p.to_path_buf();
        db.set_extension("db");
        (Some(db), Some(p.to_path_buf()))
    } else {
        let mut legacy = p.to_path_buf();
        legacy.set_extension("json");
        let legacy_opt = if legacy != p && legacy.exists() {
            Some(legacy)
        } else {
            None
        };
        (Some(p.to_path_buf()), legacy_opt)
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn configure_connection(conn: &Connection, read_only: bool) -> Result<(), String> {
    if read_only {
        conn.execute_batch(
            "PRAGMA query_only = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -8000;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| format!("sqlite pragma (ro): {e}"))?;
    } else {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -16000;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(|e| format!("sqlite pragma (rw): {e}"))?;
    }
    Ok(())
}

fn init_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS events (
            id TEXT PRIMARY KEY,
            pubkey TEXT NOT NULL,
            kind INTEGER NOT NULL,
            created_at INTEGER NOT NULL,
            rep_key TEXT,
            retention_group TEXT NOT NULL,
            raw_json TEXT NOT NULL
         );
         CREATE UNIQUE INDEX IF NOT EXISTS idx_events_rep_key
            ON events(rep_key) WHERE rep_key IS NOT NULL;
         CREATE INDEX IF NOT EXISTS idx_events_kind_created
            ON events(kind, created_at DESC);
         CREATE INDEX IF NOT EXISTS idx_events_pubkey_created
            ON events(pubkey, created_at DESC);
         CREATE INDEX IF NOT EXISTS idx_events_created
            ON events(created_at DESC);
         CREATE INDEX IF NOT EXISTS idx_events_group_created
            ON events(retention_group, created_at ASC);

         CREATE TABLE IF NOT EXISTS event_tags (
            event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
            tag_name TEXT NOT NULL,
            tag_value TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_event_tags_lookup
            ON event_tags(tag_name, tag_value);
         CREATE INDEX IF NOT EXISTS idx_event_tags_eid
            ON event_tags(event_id);",
    )
    .map_err(|e| format!("sqlite init_schema: {e}"))
}

fn should_index_tag(tag_name: &str) -> bool {
    tag_name.len() == 1
        || matches!(
            tag_name,
            "btmh" | "c_oap" | "t_oap" | "oap" | "base_model" | "arch" | "format" | "license" | "type"
        )
}

fn insert_event_tx(
    conn: &Connection,
    event: &Event,
    raw_json: &str,
    rep_key: Option<&str>,
    group: RetentionGroup,
) -> Result<bool, String> {
    let exists: Option<i32> = conn
        .query_row(
            "SELECT 1 FROM events WHERE id = ?1",
            params![event.id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("sqlite dup check: {e}"))?;
    if exists.is_some() {
        return Ok(false);
    }

    if let Some(rk) = rep_key {
        let prev: Option<(String, i64)> = conn
            .query_row(
                "SELECT id, created_at FROM events WHERE rep_key = ?1",
                params![rk],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| format!("sqlite rep_key check: {e}"))?;
        if let Some((prev_id, prev_ts)) = prev {
            if prev_ts > event.created_at {
                return Ok(false);
            }
            conn.execute("DELETE FROM events WHERE id = ?1", params![prev_id])
                .map_err(|e| format!("sqlite rep_key delete: {e}"))?;
        }
    }

    conn.execute(
        "INSERT INTO events (id, pubkey, kind, created_at, rep_key, retention_group, raw_json)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            event.id,
            event.pubkey,
            event.kind as i64,
            event.created_at,
            rep_key,
            group.as_str(),
            raw_json,
        ],
    )
    .map_err(|e| format!("sqlite insert event: {e}"))?;

    {
        let mut tag_stmt = conn
            .prepare_cached(
                "INSERT INTO event_tags (event_id, tag_name, tag_value) VALUES (?1, ?2, ?3)",
            )
            .map_err(|e| format!("sqlite prepare tag: {e}"))?;
        for t in &event.tags {
            if t.len() >= 2 && should_index_tag(&t[0]) && !t[1].is_empty() {
                tag_stmt
                    .execute(params![event.id, t[0], t[1]])
                    .map_err(|e| format!("sqlite insert tag: {e}"))?;
            }
        }
    }

    Ok(true)
}

fn trim_group_tx(
    conn: &Connection,
    group: RetentionGroup,
    chat_limit: Option<usize>,
) -> Result<(), String> {
    let limit = group.default_limit(chat_limit) as i64;
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM events WHERE retention_group = ?1",
            params![group.as_str()],
            |r| r.get(0),
        )
        .map_err(|e| format!("sqlite count group: {e}"))?;
    if count > limit {
        let excess = count - limit;
        conn.execute(
            "DELETE FROM events WHERE id IN (
                SELECT id FROM events
                WHERE retention_group = ?1
                ORDER BY created_at ASC
                LIMIT ?2
             )",
            params![group.as_str(), excess],
        )
        .map_err(|e| format!("sqlite trim group: {e}"))?;
    }
    Ok(())
}

fn is_deleted_by_author_tx(
    conn: &Connection,
    event_id: &str,
    pubkey: &str,
) -> Result<bool, String> {
    let hit: Option<i32> = conn
        .query_row(
            "SELECT 1
             FROM events d
             JOIN event_tags et ON et.event_id = d.id
             WHERE d.kind = ?1
               AND d.pubkey = ?2
               AND et.tag_name = 'e'
               AND et.tag_value = ?3
             LIMIT 1",
            params![DELETION_KIND as i64, pubkey, event_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| format!("sqlite tombstone check: {e}"))?;
    Ok(hit.is_some())
}

fn apply_deletion_tx(conn: &Connection, del: &Event) -> Result<usize, String> {
    let mut deleted = 0usize;
    for t in &del.tags {
        if t.len() < 2 || t[1].is_empty() {
            continue;
        }
        match t[0].as_str() {
            "e" => {
                // Never delete the deletion event itself
                if t[1] != del.id {
                    deleted += conn
                        .execute(
                            "DELETE FROM events WHERE id = ?1 AND pubkey = ?2",
                            params![t[1], del.pubkey],
                        )
                        .map_err(|e| format!("sqlite delete e: {e}"))?;
                }
            }
            "d" => {
                deleted += conn
                    .execute(
                        "DELETE FROM events
                         WHERE pubkey = ?1
                           AND kind >= 30000 AND kind < 40000
                           AND EXISTS (
                             SELECT 1 FROM event_tags et
                             WHERE et.event_id = events.id
                               AND et.tag_name = 'd'
                               AND et.tag_value = ?2
                           )",
                        params![del.pubkey, t[1]],
                    )
                    .map_err(|e| format!("sqlite delete d: {e}"))?;
            }
            "a" => {
                let mut parts = t[1].splitn(3, ':');
                let (Some(k_str), Some(pk), Some(d_val)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                let Ok(target_kind) = k_str.parse::<i64>() else {
                    continue;
                };
                if pk != del.pubkey {
                    continue;
                }
                deleted += conn
                    .execute(
                        "DELETE FROM events
                         WHERE pubkey = ?1
                           AND kind = ?2
                           AND EXISTS (
                             SELECT 1 FROM event_tags et
                             WHERE et.event_id = events.id
                               AND et.tag_name = 'd'
                               AND et.tag_value = ?3
                           )",
                        params![del.pubkey, target_kind, d_val],
                    )
                    .map_err(|e| format!("sqlite delete a: {e}"))?;
            }
            _ => {}
        }
    }
    Ok(deleted)
}

/// Stream top-level JSON objects `{...}` from a `[ {...}, {...} ]` file without
/// loading the entire multi-hundred-MB JSON array into memory at once.
fn stream_json_array_objects<F>(path: &Path, mut on_obj: F) -> Result<(), String>
where
    F: FnMut(&str) -> Result<(), String>,
{
    let file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let mut chunk = [0u8; 65536];
    let mut started_array = false;
    let mut depth = 0i32;
    let mut in_string = false;
    let mut escape = false;
    let mut skipping_oversized = false;
    let mut current: Vec<u8> = Vec::new();

    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        for &b in &chunk[..n] {
            if !started_array {
                if b.is_ascii_whitespace() {
                    continue;
                }
                if b == b'[' {
                    started_array = true;
                    continue;
                }
                return Err(format!("{}: expected '[' at top level", path.display()));
            }

            if depth == 0 {
                if b == b'{' {
                    depth = 1;
                    in_string = false;
                    escape = false;
                    skipping_oversized = false;
                    current.clear();
                    current.push(b);
                } else if b == b']' {
                    return Ok(());
                }
                continue;
            }

            if !skipping_oversized {
                if current.len() >= MAX_JSON_OBJECT_STREAM_BYTES {
                    // Stop buffering bytes for this oversized object, but keep tracking brace/string depth!
                    current.clear();
                    skipping_oversized = true;
                } else {
                    current.push(b);
                }
            }

            if in_string {
                if escape {
                    escape = false;
                } else if b == b'\\' {
                    escape = true;
                } else if b == b'"' {
                    in_string = false;
                }
            } else {
                match b {
                    b'"' => in_string = true,
                    b'{' => depth += 1,
                    b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            if !skipping_oversized {
                                if let Ok(s) = std::str::from_utf8(&current) {
                                    on_obj(s)?;
                                }
                            }
                            current.clear();
                            skipping_oversized = false;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

fn load_participants_set(conn: &Connection) -> Result<HashSet<String>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT DISTINCT lower(pubkey) FROM events
             WHERE kind IN (2003, 2004, 2005, 2006, 3420, 10133, 13420, 15128, 33420, 34128, 35128)",
        )
        .map_err(|e| format!("sqlite load participants: {e}"))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| format!("sqlite query participants: {e}"))?;
    let mut set = HashSet::new();
    for r in rows {
        if let Ok(pk) = r {
            set.insert(pk);
        }
    }
    Ok(set)
}

impl RelayStore {
    pub fn open(
        raw_data_path: Option<&Path>,
        chat_limit: Option<usize>,
    ) -> Result<Self, String> {
        if let Some(cl) = chat_limit {
            if cl == 0 {
                return Err("Invalid chat limit".into());
            }
        }
        let (db_path, legacy_json_path) = resolve_data_paths(raw_data_path);
        let conn = match db_path {
            Some(ref p) => {
                if let Some(parent) = p.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
                    }
                }
                Connection::open(p).map_err(|e| format!("sqlite open {}: {e}", p.display()))?
            }
            None => Connection::open_in_memory().map_err(|e| format!("sqlite in-memory: {e}"))?,
        };
        configure_connection(&conn, false)?;
        init_schema(&conn)?;

        let existing_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
            .map_err(|e| format!("sqlite count: {e}"))?;

        if existing_count == 0 {
            if let Some(ref json_path) = legacy_json_path {
                let wal_path = PathBuf::from(format!("{}.wal", json_path.display()));
                if json_path.exists() || wal_path.exists() {
                    Self::migrate_legacy_json(&conn, json_path, &wal_path, chat_limit)?;
                }
            }
        }

        let known_participants = load_participants_set(&conn)?;
        Ok(Self {
            db_path,
            chat_limit,
            writer: Mutex::new(StoreWriter {
                conn,
                known_participants,
            }),
        })
    }

    pub fn db_path(&self) -> Option<&Path> {
        self.db_path.as_deref()
    }

    /// Read `(total_events, kind_2003_archives)` from an existing SQLite DB file
    /// strictly read-only (`SQLITE_OPEN_READ_ONLY`), avoiding WAL initialization
    /// or write-handle contention when polling status while the relay is stopped.
    pub fn read_only_counts(raw_data_path: &Path) -> Option<(usize, usize)> {
        let (db_path_opt, _) = resolve_data_paths(Some(raw_data_path));
        let db_path = db_path_opt?;
        if !db_path.is_file() {
            return None;
        }
        let conn = Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok()?;
        let _ = conn.busy_timeout(std::time::Duration::from_millis(500));
        conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN kind = 2003 THEN 1 ELSE 0 END), 0) FROM events",
            [],
            |r| Ok((r.get::<_, i64>(0)? as usize, r.get::<_, i64>(1)? as usize)),
        )
        .ok()
    }

    /// Return `(total_events, kind_2003_archives)` currently stored in SQLite.
    pub fn counts(&self) -> (usize, usize) {
        self.with_read_conn(|conn| {
            conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(CASE WHEN kind = 2003 THEN 1 ELSE 0 END), 0) FROM events",
                [],
                |r| Ok((r.get::<_, i64>(0)? as usize, r.get::<_, i64>(1)? as usize)),
            )
            .map_err(|e| format!("sqlite counts: {e}"))
        })
        .unwrap_or((0, 0))
    }

    /// Verify and ingest a batch of events inside a single SQLite transaction
    /// (used for fast ~1-2s local catalog mirroring from `/snapshot.json`).
    pub fn ingest_batch(&self, events: &[Event]) -> Result<(usize, usize), String> {
        if events.is_empty() {
            return Ok((0, 0));
        }
        let now = now_secs();
        let mut prepared: Vec<(&Event, String)> = Vec::with_capacity(events.len());
        let mut skipped = 0usize;
        for ev in events {
            if is_ephemeral_kind(ev.kind) || !is_allowed_stored_kind(ev.kind) {
                skipped += 1;
                continue;
            }
            if ev.created_at > now.saturating_add(MAX_FUTURE_SKEW_SEC) {
                skipped += 1;
                continue;
            }
            let Ok(compact_raw) = serde_json::to_string(ev) else {
                skipped += 1;
                continue;
            };
            if compact_raw.len() > max_event_bytes_for_kind(ev.kind) || !verify_event(ev) {
                skipped += 1;
                continue;
            }
            prepared.push((ev, compact_raw));
        }

        let mut guard = self.writer.lock().unwrap();
        let tx = guard
            .conn
            .unchecked_transaction()
            .map_err(|e| format!("sqlite batch tx: {e}"))?;
        let mut inserted = 0usize;
        let mut touched_groups: HashSet<RetentionGroup> = HashSet::new();
        let mut new_participants: Vec<String> = Vec::new();
        let mut batch_deletions: Vec<&Event> = Vec::new();
        let mut had_deletion = false;

        for (ev, raw_json) in &prepared {
            if validate_stored_event_structure(ev, Some(&guard.known_participants)).is_err() {
                skipped += 1;
                continue;
            }
            if ev.kind != DELETION_KIND && is_deleted_by_author_tx(&tx, &ev.id, &ev.pubkey)? {
                skipped += 1;
                continue;
            }
            if ev.kind == DELETION_KIND {
                let _ = apply_deletion_tx(&tx, ev)?;
                batch_deletions.push(ev);
                had_deletion = true;
            }
            let rk = replacement_key(ev);
            let grp = retention_group(ev.kind);
            if insert_event_tx(&tx, ev, raw_json, rk.as_deref(), grp)? {
                inserted += 1;
                touched_groups.insert(grp);
                if is_participant_kind(ev.kind) {
                    let pk = ev.pubkey.to_ascii_lowercase();
                    new_participants.push(pk);
                }
            } else {
                skipped += 1;
            }
        }
        // Replay any deletions seen earlier in this batch so newest-first batch sync
        // cannot resurrect events that appeared later in the same batch.
        for del in batch_deletions {
            let _ = apply_deletion_tx(&tx, del)?;
        }

        for grp in touched_groups {
            trim_group_tx(&tx, grp, self.chat_limit)?;
        }
        tx.commit().map_err(|e| format!("sqlite batch commit: {e}"))?;

        for pk in new_participants {
            guard.known_participants.insert(pk);
        }
        if had_deletion {
            if let Ok(reloaded) = load_participants_set(&guard.conn) {
                guard.known_participants = reloaded;
            }
        }
        Ok((inserted, skipped))
    }

    fn migrate_legacy_json(
        conn: &Connection,
        json_path: &Path,
        wal_path: &Path,
        chat_limit: Option<usize>,
    ) -> Result<(), String> {
        let verify_on_load = std::env::var("NF_VERIFY_ON_LOAD").ok().as_deref() == Some("1");
        let now = now_secs();
        let mut participants = HashSet::new();
        let mut deletions: Vec<Event> = Vec::new();
        let mut pending_giftwraps: Vec<(Event, String)> = Vec::new();
        let mut migrated = 0usize;

        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| format!("sqlite begin migrate: {e}"))?;

        let mut process_raw = |raw_str: &str| -> Result<(), String> {
            let trimmed = raw_str.trim();
            if trimmed.is_empty() || trimmed.len() > MAX_JSON_OBJECT_STREAM_BYTES {
                return Ok(());
            }
            let Ok(ev) = serde_json::from_str::<Event>(trimmed) else {
                return Ok(());
            };
            let Ok(compact_raw) = serde_json::to_string(&ev) else {
                return Ok(());
            };
            if compact_raw.len() > max_event_bytes_for_kind(ev.kind) {
                return Ok(());
            }
            if !is_allowed_stored_kind(ev.kind) {
                return Ok(());
            }
            if ev.created_at > now.saturating_add(MAX_FUTURE_SKEW_SEC) {
                return Ok(());
            }
            if verify_on_load && !verify_event(&ev) {
                return Ok(());
            }
            if ev.kind == 1059 {
                // First structural filter (`nym-sync`, oversized, non-`p` tags dropped immediately)
                if is_valid_nip59_gift_wrap(&ev, None) {
                    pending_giftwraps.push((ev, compact_raw));
                }
                return Ok(());
            }
            if validate_stored_event_structure(&ev, None).is_err() {
                return Ok(());
            }
            if is_participant_kind(ev.kind) {
                participants.insert(ev.pubkey.to_ascii_lowercase());
            }
            if ev.kind == DELETION_KIND {
                deletions.push(ev.clone());
            }
            let rk = replacement_key(&ev);
            let grp = retention_group(ev.kind);
            if insert_event_tx(conn, &ev, &compact_raw, rk.as_deref(), grp)? {
                migrated += 1;
            }
            Ok(())
        };

        if json_path.exists() {
            if let Err(err) = stream_json_array_objects(json_path, &mut process_raw) {
                eprintln!("[nf-relay] warning migrating {}: {err}", json_path.display());
            }
        }

        if wal_path.exists() {
            if let Ok(wf) = File::open(wal_path) {
                let reader = BufReader::new(wf);
                for line in reader.lines().map_while(Result::ok) {
                    let _ = process_raw(&line);
                }
            }
        }

        for (gw, raw_gw) in pending_giftwraps {
            if is_valid_nip59_gift_wrap(&gw, Some(&participants)) {
                let grp = retention_group(gw.kind);
                if insert_event_tx(conn, &gw, &raw_gw, None, grp)? {
                    migrated += 1;
                }
            }
        }

        for del in &deletions {
            let _ = apply_deletion_tx(conn, del)?;
        }

        for grp in [
            RetentionGroup::Archive,
            RetentionGroup::Catalog,
            RetentionGroup::Location,
            RetentionGroup::Health,
            RetentionGroup::Reactions,
            RetentionGroup::Patches,
            RetentionGroup::Spaces,
            RetentionGroup::GiftWrap,
            RetentionGroup::Chat,
            RetentionGroup::Other,
        ] {
            trim_group_tx(conn, grp, chat_limit)?;
        }

        conn.execute_batch("COMMIT; PRAGMA wal_checkpoint(TRUNCATE); PRAGMA shrink_memory;")
            .map_err(|e| format!("sqlite commit migrate: {e}"))?;
        eprintln!(
            "[nf-relay] migrated {} valid events from {} into SQLite WAL",
            migrated,
            json_path.display()
        );
        Ok(())
    }

    pub fn ingest(&self, event: &Event, raw_json: &str) -> IngestOutcome {
        if raw_json.len() > max_event_bytes_for_kind(event.kind) {
            return IngestOutcome::Rejected("invalid: event too large".into());
        }
        let now = now_secs();
        if event.created_at > now.saturating_add(MAX_FUTURE_SKEW_SEC) {
            return IngestOutcome::Rejected("invalid: created_at too far in the future".into());
        }
        if !verify_event(event) {
            return IngestOutcome::Rejected("invalid: bad signature".into());
        }
        if is_ephemeral_kind(event.kind) {
            return IngestOutcome::Ephemeral;
        }

        let mut guard = self.writer.lock().unwrap();
        if let Err(reason) = validate_stored_event_structure(event, Some(&guard.known_participants))
        {
            return IngestOutcome::Rejected(reason.into());
        }

        let rep_key = replacement_key(event);
        let group = retention_group(event.kind);
        let res = (|| -> Result<Option<bool>, String> {
            let tx = guard
                .conn
                .unchecked_transaction()
                .map_err(|e| format!("sqlite tx: {e}"))?;
            // Fast duplicate check before running NIP-09 deletion
            let dup: Option<i32> = tx
                .query_row(
                    "SELECT 1 FROM events WHERE id = ?1",
                    params![event.id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| format!("sqlite dup: {e}"))?;
            if dup.is_some() {
                return Ok(Some(false));
            }
            // NIP-09 tombstone guard: reject events already deleted by their author
            if event.kind != DELETION_KIND
                && is_deleted_by_author_tx(&tx, &event.id, &event.pubkey)?
            {
                return Ok(None);
            }
            if event.kind == DELETION_KIND {
                let _ = apply_deletion_tx(&tx, event)?;
            }
            let inserted = insert_event_tx(&tx, event, raw_json, rep_key.as_deref(), group)?;
            if inserted {
                trim_group_tx(&tx, group, self.chat_limit)?;
            }
            tx.commit().map_err(|e| format!("sqlite commit: {e}"))?;
            Ok(Some(inserted))
        })();

        match res {
            Ok(Some(true)) => {
                if is_participant_kind(event.kind) {
                    guard
                        .known_participants
                        .insert(event.pubkey.to_ascii_lowercase());
                }
                if event.kind == DELETION_KIND {
                    if let Ok(reloaded) = load_participants_set(&guard.conn) {
                        guard.known_participants = reloaded;
                    }
                }
                IngestOutcome::Stored {
                    affects_views: affects_http_views(event.kind),
                }
            }
            Ok(Some(false)) => IngestOutcome::Duplicate,
            Ok(None) => IngestOutcome::Rejected(
                "deleted: event was deleted by author (NIP-09)".into(),
            ),
            Err(e) => {
                eprintln!("[nf-relay] sqlite ingest error: {e}");
                IngestOutcome::Rejected("error: internal storage error".into())
            }
        }
    }

    fn with_read_conn<T, F>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce(&Connection) -> Result<T, String>,
    {
        if let Some(ref p) = self.db_path {
            let ro = Connection::open_with_flags(
                p,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| format!("sqlite ro open: {e}"))?;
            configure_connection(&ro, true)?;
            f(&ro)
        } else {
            let guard = self.writer.lock().unwrap();
            f(&guard.conn)
        }
    }

    pub fn get_event_raw_by_id(&self, id: &str) -> Option<String> {
        self.with_read_conn(|conn| {
            conn.query_row(
                "SELECT raw_json FROM events WHERE id = ?1",
                params![id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| format!("sqlite get_by_id: {e}"))
        })
        .ok()
        .flatten()
    }

    /// Execute a multi-filter NIP-01 `REQ` using indexed SQLite queries, returning
    /// matching raw JSON event strings deduplicated across filters in the request.
    pub fn query_req_filters(
        &self,
        filters: &[serde_json::Map<String, Value>],
        trusted_scrapers: &HashSet<String>,
    ) -> Vec<String> {
        self.with_read_conn(|conn| {
            let mut seen_ids = HashSet::new();
            let mut out = Vec::new();
            for f in filters {
                let rows = query_single_filter_sql(conn, f, trusted_scrapers)?;
                for (id, raw) in rows {
                    if seen_ids.insert(id) {
                        out.push(raw);
                    }
                }
            }
            Ok(out)
        })
        .unwrap_or_default()
    }

    /// Stream view-relevant events one row at a time from SQLite (zero bulk `Vec` allocation),
    /// ordered with `trusted_scrapers` first and then `created_at DESC`.
    pub fn stream_view_events_by_kinds<F>(
        &self,
        kinds: &[u32],
        trusted_scrapers: &HashSet<String>,
        mut on_row: F,
    ) -> Result<(), String>
    where
        F: FnMut(u32, &str),
    {
        if kinds.is_empty() {
            return Ok(());
        }
        self.with_read_conn(|conn| {
            let mut bind_vals: Vec<rusqlite::types::Value> = Vec::new();
            let kind_ph = std::iter::repeat("?")
                .take(kinds.len())
                .collect::<Vec<_>>()
                .join(",");
            for &k in kinds {
                bind_vals.push(rusqlite::types::Value::Integer(k as i64));
            }
            let order_sql = if !trusted_scrapers.is_empty() {
                let ts_list: Vec<&String> = trusted_scrapers.iter().collect();
                let ts_ph = std::iter::repeat("?")
                    .take(ts_list.len())
                    .collect::<Vec<_>>()
                    .join(",");
                for pk in ts_list {
                    bind_vals.push(rusqlite::types::Value::Text(pk.clone()));
                }
                format!(
                    "ORDER BY (CASE WHEN lower(pubkey) IN ({ts_ph}) THEN 1 ELSE 0 END) DESC, created_at DESC"
                )
            } else {
                "ORDER BY created_at DESC".into()
            };
            let sql = format!("SELECT kind, raw_json FROM events WHERE kind IN ({kind_ph}) {order_sql}");
            let mut stmt = conn
                .prepare(&sql)
                .map_err(|e| format!("sqlite prepare stream_view: {e}"))?;
            let mut rows = stmt
                .query(params_from_iter(bind_vals.iter()))
                .map_err(|e| format!("sqlite query stream_view: {e}"))?;
            while let Some(row) = rows
                .next()
                .map_err(|e| format!("sqlite next stream_view: {e}"))?
            {
                let k: i64 = row.get(0).unwrap_or(0);
                if let Ok(raw_ref) = row.get_ref(1) {
                    if let Ok(s) = raw_ref.as_str() {
                        on_row(k as u32, s);
                    }
                }
            }
            Ok(())
        })
    }
}

fn query_single_filter_sql(
    conn: &Connection,
    filter: &serde_json::Map<String, Value>,
    trusted_scrapers: &HashSet<String>,
) -> Result<Vec<(String, String)>, String> {
    let raw_limit = filter.get("limit").and_then(|v| v.as_i64());
    if let Some(l) = raw_limit {
        if l <= 0 {
            return Ok(Vec::new());
        }
    }
    let effective_limit = raw_limit
        .map(|l| (l as usize).min(MAX_REQ_LIMIT))
        .unwrap_or(MAX_REQ_LIMIT);

    let mut clauses: Vec<String> = Vec::new();
    let mut bind_vals: Vec<rusqlite::types::Value> = Vec::new();
    let mut needs_post_filter = false;

    if let Some(ids_val) = filter.get("ids") {
        let Some(arr) = ids_val.as_array() else {
            return Ok(Vec::new());
        };
        if arr.is_empty() {
            return Ok(Vec::new());
        }
        let strs: Vec<&str> = arr
            .iter()
            .take(MAX_FILTER_ARRAY_LEN)
            .filter_map(|v| v.as_str())
            .collect();
        if strs.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = std::iter::repeat("?")
            .take(strs.len())
            .collect::<Vec<_>>()
            .join(",");
        clauses.push(format!("e.id IN ({placeholders})"));
        for s in strs {
            bind_vals.push(rusqlite::types::Value::Text(s.to_string()));
        }
    }

    if let Some(kinds_val) = filter.get("kinds") {
        let Some(arr) = kinds_val.as_array() else {
            return Ok(Vec::new());
        };
        if arr.is_empty() {
            return Ok(Vec::new());
        }
        let ints: Vec<i64> = arr
            .iter()
            .take(MAX_FILTER_ARRAY_LEN)
            .filter_map(|v| v.as_u64().map(|n| n as i64))
            .collect();
        if ints.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = std::iter::repeat("?")
            .take(ints.len())
            .collect::<Vec<_>>()
            .join(",");
        clauses.push(format!("e.kind IN ({placeholders})"));
        for k in ints {
            bind_vals.push(rusqlite::types::Value::Integer(k));
        }
    }

    if let Some(author) = filter.get("author").and_then(|v| v.as_str()) {
        clauses.push("e.pubkey = ?".into());
        bind_vals.push(rusqlite::types::Value::Text(author.to_string()));
    }

    if let Some(authors_val) = filter.get("authors") {
        let Some(arr) = authors_val.as_array() else {
            return Ok(Vec::new());
        };
        if !arr.is_empty() {
            let strs: Vec<&str> = arr
            .iter()
            .take(MAX_FILTER_ARRAY_LEN)
            .filter_map(|v| v.as_str())
            .collect();
            if strs.is_empty() {
                return Ok(Vec::new());
            }
            let placeholders = std::iter::repeat("?")
                .take(strs.len())
                .collect::<Vec<_>>()
                .join(",");
            clauses.push(format!("e.pubkey IN ({placeholders})"));
            for s in strs {
                bind_vals.push(rusqlite::types::Value::Text(s.to_string()));
            }
        }
    }

    if let Some(since) = filter.get("since").and_then(|v| v.as_i64()) {
        clauses.push("e.created_at >= ?".into());
        bind_vals.push(rusqlite::types::Value::Integer(since));
    }

    if let Some(until) = filter.get("until").and_then(|v| v.as_i64()) {
        clauses.push("e.created_at <= ?".into());
        bind_vals.push(rusqlite::types::Value::Integer(until));
    }

    for (k, val) in filter {
        let Some(tag_name) = k.strip_prefix('#') else {
            continue;
        };
        if tag_name.is_empty() {
            continue;
        }
        let Some(wanted) = val.as_array() else {
            return Ok(Vec::new());
        };
        if wanted.is_empty() {
            return Ok(Vec::new());
        }
        if !should_index_tag(tag_name) {
            needs_post_filter = true;
            continue;
        }
        let strs: Vec<&str> = wanted
            .iter()
            .take(MAX_FILTER_ARRAY_LEN)
            .filter_map(|v| v.as_str())
            .collect();
        if strs.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = std::iter::repeat("?")
            .take(strs.len())
            .collect::<Vec<_>>()
            .join(",");
        clauses.push(format!(
            "EXISTS (SELECT 1 FROM event_tags et WHERE et.event_id = e.id AND et.tag_name = ? AND et.tag_value IN ({placeholders}))"
        ));
        bind_vals.push(rusqlite::types::Value::Text(tag_name.to_string()));
        for s in strs {
            bind_vals.push(rusqlite::types::Value::Text(s.to_string()));
        }
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    let order_sql = if !trusted_scrapers.is_empty() {
        let ts_list: Vec<&String> = trusted_scrapers.iter().collect();
        let placeholders = std::iter::repeat("?")
            .take(ts_list.len())
            .collect::<Vec<_>>()
            .join(",");
        for pk in ts_list {
            bind_vals.push(rusqlite::types::Value::Text(pk.clone()));
        }
        format!(
            "ORDER BY (CASE WHEN e.kind = 2005 AND lower(e.pubkey) IN ({placeholders}) THEN 1 ELSE 0 END) DESC, e.created_at DESC"
        )
    } else {
        "ORDER BY e.created_at DESC".into()
    };

    let sql_limit = if needs_post_filter {
        MAX_REQ_LIMIT as i64
    } else {
        effective_limit as i64
    };
    bind_vals.push(rusqlite::types::Value::Integer(sql_limit));

    let sql = format!("SELECT e.id, e.raw_json FROM events e {where_sql} {order_sql} LIMIT ?");
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("sqlite prepare req: {e}"))?;
    let rows = stmt
        .query_map(params_from_iter(bind_vals.iter()), |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(|e| format!("sqlite exec req: {e}"))?;

    let mut out = Vec::new();
    for row in rows {
        let Ok((id, raw)) = row else {
            continue;
        };
        if needs_post_filter {
            let Ok(ev) = serde_json::from_str::<Event>(&raw) else {
                continue;
            };
            if !matches_filter(&ev, filter) {
                continue;
            }
        }
        out.push((id, raw));
        if out.len() >= effective_limit {
            break;
        }
    }
    Ok(out)
}
