//! Bounded in-memory LRU cache for MCP `2026-07-28` `CacheableResult` (`SEP-2549`).
//!
//! Caching is strictly opt-in and fail-closed:
//! - Only successful (`isError != true`) `tools/call` results declaring explicit cacheability metadata
//!   (`cacheControl` / `cache` / `_meta.cacheControl`) with positive TTL (or `cacheable: true`) and
//!   without `noStore: true` are cached.
//! - Tools without an explicit read-only hint, tools with a destructive hint,
//!   calls that triggered interactive elicitation, and entries exceeding [`MAX_ENTRY_BYTES`] are never cached.
//! - Cache keys bind `(tenant_id, principal_id, server_id, entry_fingerprint_sha256, tool_name, tool_pin_digest, args_sha256, session_scope)`
//!   so different credentials/configs, drifted tool schemas, and distinct sessions never cross-contaminate.
//! - Expiry uses the caller's monotonic [`crate::transport::Clock`].

use std::collections::HashMap;

use serde_json::Value;

use crate::digest::sha256_hex;
use crate::entry::{Entry, Kind};
use crate::pin::canonical_sha256;

/// Maximum number of cached tool results held in memory at once.
pub const MAX_ENTRIES: usize = 128;
/// Maximum serialized byte size of one cached result (256 KiB).
pub const MAX_ENTRY_BYTES: usize = 256 * 1024;
/// Maximum total serialized bytes held across all cached entries (8 MiB).
pub const MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
/// Minimum clamped TTL in milliseconds (1 second).
pub const MIN_TTL_MS: u64 = 1_000;
/// Maximum clamped TTL in milliseconds (1 hour).
pub const MAX_TTL_MS: u64 = 3_600_000;
/// Conservative default TTL when a server sets `cacheable: true` without an explicit TTL (60 seconds).
pub const DEFAULT_TTL_MS: u64 = 60_000;
/// Maximum ETag length retained on a cached entry.
pub const MAX_ETAG_BYTES: usize = 256;

/// Requested sharing scope on a server's cache directive.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CacheScope {
    /// Isolated to the calling session (default).
    Session,
    /// Shared across sessions that use the exact same server entry and credentials.
    Shared,
}

/// Parsed server cacheability directive from a `tools/call` response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheDirective {
    pub ttl_ms: u64,
    pub scope: CacheScope,
    pub etag: Option<String>,
}

/// Effective session isolation component of a [`CacheKey`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SessionScope {
    Session(String),
    Shared,
}

/// Lookup identity for one cached tool result.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Tenant and acting principal, including for shared entries.
    pub partition: (String, String),
    pub server_id: String,
    pub entry_fingerprint_sha256: String,
    pub tool_name: String,
    pub tool_pin_digest: String,
    pub args_sha256: String,
    pub session_scope: SessionScope,
}

/// One cached MCP tool call response.
#[derive(Clone, Debug)]
struct CacheEntry {
    result: Value,
    etag: Option<String>,
    expires_at_ms: u64,
    bytes: usize,
    last_used_seq: u64,
}

/// SHA-256 hex digest of an entry's resolved config/credential fingerprint.
pub fn entry_fingerprint_hash(entry: &Entry) -> String {
    sha256_hex(entry.fingerprint().as_bytes())
}

/// Host-written identity, never taken from MCP arguments or cache directives.
#[derive(Clone, Copy, Debug)]
pub struct CacheCaller<'a> {
    pub tenant_id: &'a str,
    pub principal_id: &'a str,
    pub session_id: &'a str,
}

impl CacheCaller<'_> {
    fn partition(self) -> (String, String) {
        (self.tenant_id.to_owned(), self.principal_id.to_owned())
    }

    fn can_share(self) -> bool {
        !self.tenant_id.is_empty() && !self.principal_id.is_empty()
    }
}

/// Cache only explicitly read-only results; malformed hints do not authorize caching.
pub fn is_tool_cacheable(listed_tool: &Value) -> bool {
    let annotations = &listed_tool["annotations"];
    annotations["readOnlyHint"] == true
        && annotations
            .get("destructiveHint")
            .is_none_or(|hint| hint == false)
}

/// Parse SEP-2549 cacheability metadata from a successful `tools/call` response.
///
/// Returns `None` (do not cache) on `isError: true`, `noStore: true`, `cacheable: false`,
/// `ttlSeconds == 0`, unknown `scope`, or absent cacheability metadata.
pub fn parse_cache_directive(result: &Value) -> Option<CacheDirective> {
    let obj = result.as_object()?;
    if obj.get("isError") == Some(&Value::Bool(true)) {
        return None;
    }
    if is_explicit_no_store(obj) {
        return None;
    }

    // Validate EVERY present directive object and merge fail-closed: any `noStore: true`,
    // `cacheable: false`, non-positive TTL, or unknown scope in any directive aborts caching;
    // minimum TTL wins; any non-shared/session directive forces `CacheScope::Session`.
    let candidates = [
        obj.get("cacheControl"),
        obj.get("cache"),
        obj.get("_meta").and_then(|m| m.get("cacheControl")),
        obj.get("_meta").and_then(|m| m.get("cache")),
    ];
    let mut parsed_any = false;
    let mut min_ttl_ms: Option<u64> = None;
    let mut any_cacheable_true = false;
    let mut all_shared = true;
    let mut etag: Option<String> = None;
    for candidate in candidates.into_iter().flatten() {
        let map = candidate.as_object()?;
        let partial = parse_partial_directive_map(map)?;
        parsed_any = true;
        if let Some(ms) = partial.ttl_ms {
            min_ttl_ms = Some(min_ttl_ms.map_or(ms, |prev| prev.min(ms)));
        }
        any_cacheable_true |= partial.cacheable_true;
        if partial.scope != CacheScope::Shared {
            all_shared = false;
        }
        if etag.is_none() {
            etag = partial.etag;
        }
    }
    if !parsed_any {
        let partial = parse_partial_directive_map(obj)?;
        min_ttl_ms = partial.ttl_ms;
        any_cacheable_true = partial.cacheable_true;
        all_shared = partial.scope == CacheScope::Shared;
        etag = partial.etag;
    }
    let ttl_ms = match min_ttl_ms {
        Some(ms) => ms,
        None if any_cacheable_true => DEFAULT_TTL_MS,
        None => return None,
    };
    Some(CacheDirective {
        ttl_ms,
        scope: if all_shared {
            CacheScope::Shared
        } else {
            CacheScope::Session
        },
        etag,
    })
}

struct PartialDirective {
    ttl_ms: Option<u64>,
    cacheable_true: bool,
    scope: CacheScope,
    etag: Option<String>,
}

fn is_explicit_no_store(map: &serde_json::Map<String, Value>) -> bool {
    for key in ["noStore", "no_store"] {
        match map.get(key) {
            None | Some(Value::Null) | Some(Value::Bool(false)) => {}
            Some(_) => return true,
        }
    }
    match map.get("cacheable") {
        None | Some(Value::Null) | Some(Value::Bool(true)) => false,
        Some(_) => true,
    }
}

fn parse_partial_directive_map(dir: &serde_json::Map<String, Value>) -> Option<PartialDirective> {
    if is_explicit_no_store(dir) {
        return None;
    }
    let cacheable_true = match dir.get("cacheable") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(true)) => true,
        Some(_) => return None,
    };

    let mut ttl_ms: Option<u64> = None;
    for key in [
        "ttlSeconds",
        "ttl_seconds",
        "maxAge",
        "max_age",
        "maxAgeSeconds",
    ] {
        let Some(raw) = dir.get(key) else {
            continue;
        };
        if raw.is_null() {
            continue;
        }
        let parsed = parse_positive_ttl_ms(raw)?;
        ttl_ms = Some(ttl_ms.map_or(parsed, |prev| prev.min(parsed)));
    }

    let scope = match dir.get("scope") {
        None | Some(Value::Null) => CacheScope::Session,
        Some(Value::String(s)) if s == "session" => CacheScope::Session,
        Some(Value::String(s)) if s == "shared" => CacheScope::Shared,
        Some(_) => return None,
    };

    let etag = dir
        .get("etag")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= MAX_ETAG_BYTES)
        .map(str::to_string);

    Some(PartialDirective {
        ttl_ms,
        cacheable_true,
        scope,
        etag,
    })
}

fn parse_positive_ttl_ms(value: &Value) -> Option<u64> {
    if let Some(u) = value.as_u64() {
        if u == 0 {
            return None;
        }
        return Some(u.saturating_mul(1_000).clamp(MIN_TTL_MS, MAX_TTL_MS));
    }
    if let Some(i) = value.as_i64() {
        if i <= 0 {
            return None;
        }
        return Some(
            (i as u64)
                .saturating_mul(1_000)
                .clamp(MIN_TTL_MS, MAX_TTL_MS),
        );
    }
    let f = value.as_f64()?;
    if !f.is_finite() || f <= 0.0 {
        return None;
    }
    let ms = (f * 1_000.0).round();
    if !ms.is_finite() || ms <= 0.0 {
        return None;
    }
    let ms_u64 = if ms >= MAX_TTL_MS as f64 {
        MAX_TTL_MS
    } else {
        ms as u64
    };
    Some(ms_u64.clamp(MIN_TTL_MS, MAX_TTL_MS))
}

/// Whether `entry` may share `scope: "shared"` cached results across sessions.
///
/// Fail-closed: `shttp`/`sse` transports can dynamically acquire a per-session OAuth Bearer token
/// via a 401 `WWW-Authenticate: Bearer` challenge even when `entry.config.oauth` is `None`, so
/// HTTP/SSE entries and `scope: "session"` entries always isolate cached results by session.
pub fn allows_shared_cache(entry: &Entry) -> bool {
    !entry.per_session()
        && entry.config.oauth.is_none()
        && !matches!(entry.kind, Kind::Shttp | Kind::Sse)
}

/// Resolve the effective [`SessionScope`] for storing a cached result.
///
/// Forces session isolation for `scope: "session"`, HTTP/SSE, and OAuth-authenticated server entries
/// whose credentials or dynamic Bearer tokens may vary per session. Returns `None` if session-scoped
/// without a session id.
pub fn resolve_store_scope(
    requested: CacheScope,
    entry: &Entry,
    session_id: &str,
) -> Option<SessionScope> {
    match requested {
        CacheScope::Shared if allows_shared_cache(entry) => Some(SessionScope::Shared),
        CacheScope::Session | CacheScope::Shared => {
            (!session_id.is_empty()).then(|| SessionScope::Session(session_id.to_string()))
        }
    }
}

/// Bounded in-memory LRU cache of MCP `tools/call` results.
#[derive(Debug)]
pub struct ResultCache {
    entries: HashMap<CacheKey, CacheEntry>,
    total_bytes: usize,
    seq: u64,
    max_entries: usize,
    max_entry_bytes: usize,
    max_total_bytes: usize,
}

impl Default for ResultCache {
    fn default() -> Self {
        Self::with_limits(MAX_ENTRIES, MAX_ENTRY_BYTES, MAX_TOTAL_BYTES)
    }
}

impl ResultCache {
    /// Create a cache with explicit entry and byte caps (useful for unit tests).
    pub fn with_limits(max_entries: usize, max_entry_bytes: usize, max_total_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            total_bytes: 0,
            seq: 0,
            max_entries,
            max_entry_bytes,
            max_total_bytes,
        }
    }

    /// Number of live or unpurged entries currently stored.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total serialized bytes currently held by the cache.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Look up a cached `tools/call` result for `entry`/`tool_name`/`tool_pin_digest`/`args` at `now_ms`.
    ///
    /// Checks the calling session's scope first, then `Shared` when `entry` permits cross-session sharing.
    pub fn lookup(
        &mut self,
        entry: &Entry,
        tool_name: &str,
        tool_pin_digest: &str,
        args: &Value,
        caller: CacheCaller<'_>,
        now_ms: u64,
    ) -> Option<Value> {
        let partition = caller.partition();
        let session_id = caller.session_id;
        let fp = entry_fingerprint_hash(entry);
        let args_hash = canonical_sha256(args);
        if !session_id.is_empty() {
            let key = CacheKey {
                server_id: entry.name.clone(),
                partition: partition.clone(),
                entry_fingerprint_sha256: fp.clone(),
                tool_name: tool_name.to_string(),
                tool_pin_digest: tool_pin_digest.to_string(),
                args_sha256: args_hash.clone(),
                session_scope: SessionScope::Session(session_id.to_string()),
            };
            if let Some(hit) = self.get(&key, now_ms) {
                return Some(hit);
            }
        }
        if caller.can_share() && allows_shared_cache(entry) {
            let key = CacheKey {
                server_id: entry.name.clone(),
                partition,
                entry_fingerprint_sha256: fp,
                tool_name: tool_name.to_string(),
                tool_pin_digest: tool_pin_digest.to_string(),
                args_sha256: args_hash,
                session_scope: SessionScope::Shared,
            };
            if let Some(hit) = self.get(&key, now_ms) {
                return Some(hit);
            }
        }
        None
    }

    /// Store a successful `tools/call` result if it declares valid cacheability metadata and fits caps.
    ///
    /// Returns `true` if cached, `false` if skipped.
    #[allow(clippy::too_many_arguments)]
    pub fn store_if_cacheable(
        &mut self,
        entry: &Entry,
        listed_tool: &Value,
        tool_name: &str,
        tool_pin_digest: &str,
        args: &Value,
        caller: CacheCaller<'_>,
        result: &Value,
        now_ms: u64,
    ) -> bool {
        if !is_tool_cacheable(listed_tool) {
            return false;
        }
        let Some(directive) = parse_cache_directive(result) else {
            return false;
        };
        let partition = caller.partition();
        let scope = if caller.can_share() {
            directive.scope
        } else {
            CacheScope::Session
        };
        let Some(session_scope) = resolve_store_scope(scope, entry, caller.session_id) else {
            return false;
        };
        let key = CacheKey {
            server_id: entry.name.clone(),
            partition,
            entry_fingerprint_sha256: entry_fingerprint_hash(entry),
            tool_name: tool_name.to_string(),
            tool_pin_digest: tool_pin_digest.to_string(),
            args_sha256: canonical_sha256(args),
            session_scope,
        };
        self.insert(
            key,
            result.clone(),
            directive.etag,
            directive.ttl_ms,
            now_ms,
        )
    }

    /// Look up one exact [`CacheKey`] at monotonic timestamp `now_ms`.
    pub fn get(&mut self, key: &CacheKey, now_ms: u64) -> Option<Value> {
        let expired = self
            .entries
            .get(key)
            .is_some_and(|e| now_ms >= e.expires_at_ms);
        if expired {
            if let Some(removed) = self.entries.remove(key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
            }
            return None;
        }
        let entry = self.entries.get_mut(key)?;
        self.seq = self.seq.saturating_add(1);
        entry.last_used_seq = self.seq;
        Some(entry.result.clone())
    }

    /// Insert an entry with LRU eviction under entry-count and byte caps.
    pub fn insert(
        &mut self,
        key: CacheKey,
        result: Value,
        etag: Option<String>,
        ttl_ms: u64,
        now_ms: u64,
    ) -> bool {
        if self.max_entries == 0 || self.max_entry_bytes == 0 || self.max_total_bytes == 0 {
            return false;
        }
        let bytes = result.to_string().len();
        if bytes > self.max_entry_bytes || bytes > self.max_total_bytes {
            return false;
        }
        self.purge_expired(now_ms);
        if let Some(previous) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(previous.bytes);
        }
        while self.entries.len() >= self.max_entries
            || self.total_bytes.saturating_add(bytes) > self.max_total_bytes
        {
            let Some(victim) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used_seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(removed) = self.entries.remove(&victim) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.bytes);
            }
        }
        self.seq = self.seq.saturating_add(1);
        let entry = CacheEntry {
            result,
            etag,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
            bytes,
            last_used_seq: self.seq,
        };
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        self.entries.insert(key, entry);
        true
    }

    /// Read the stored ETag for a live entry, if any.
    pub fn etag(&self, key: &CacheKey, now_ms: u64) -> Option<&str> {
        self.entries
            .get(key)
            .filter(|e| now_ms < e.expires_at_ms)
            .and_then(|e| e.etag.as_deref())
    }

    /// Remove all cached entries belonging to `entry_fingerprint_sha256`.
    pub fn invalidate_fingerprint(&mut self, fingerprint_sha256: &str) {
        self.entries.retain(|key, entry| {
            let keep = key.entry_fingerprint_sha256 != fingerprint_sha256;
            if !keep {
                self.total_bytes = self.total_bytes.saturating_sub(entry.bytes);
            }
            keep
        });
    }

    /// Remove all cached entries belonging to `server_id`.
    pub fn invalidate_server(&mut self, server_id: &str) {
        self.entries.retain(|key, entry| {
            let keep = key.server_id != server_id;
            if !keep {
                self.total_bytes = self.total_bytes.saturating_sub(entry.bytes);
            }
            keep
        });
    }

    /// Remove every cached entry.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
    }

    fn purge_expired(&mut self, now_ms: u64) {
        self.entries.retain(|_, entry| {
            let keep = now_ms < entry.expires_at_ms;
            if !keep {
                self.total_bytes = self.total_bytes.saturating_sub(entry.bytes);
            }
            keep
        });
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn key(name: &str, session: SessionScope) -> CacheKey {
        CacheKey {
            partition: ("tenant".into(), "principal".into()),
            server_id: "acme".to_string(),
            entry_fingerprint_sha256: "fp1".to_string(),
            tool_name: name.to_string(),
            tool_pin_digest: "pin1".to_string(),
            args_sha256: "args1".to_string(),
            session_scope: session,
        }
    }

    #[test]
    fn parses_sep2549_cache_directives_and_fails_closed() {
        // cacheControl with ttlSeconds + etag + scope
        let d = parse_cache_directive(&json!({
            "content": [{ "type": "text", "text": "ok" }],
            "cacheControl": { "ttlSeconds": 30, "etag": "\"v1\"", "scope": "shared" }
        }))
        .expect("directive");
        assert_eq!(d.ttl_ms, 30_000);
        assert_eq!(d.scope, CacheScope::Shared);
        assert_eq!(d.etag.as_deref(), Some("\"v1\""));

        // _meta.cacheControl with maxAge and clamping
        let clamped = parse_cache_directive(&json!({
            "content": [],
            "_meta": { "cacheControl": { "maxAge": 99_999 } }
        }))
        .expect("clamped");
        assert_eq!(clamped.ttl_ms, MAX_TTL_MS);
        assert_eq!(clamped.scope, CacheScope::Session);

        // cacheable: true without explicit TTL gets default TTL
        let def = parse_cache_directive(&json!({
            "content": [],
            "cache": { "cacheable": true }
        }))
        .expect("default ttl");
        assert_eq!(def.ttl_ms, DEFAULT_TTL_MS);

        // Fail-closed cases: isError, noStore, ttlSeconds == 0, cacheable: false, unknown scope, no directive
        for nope in [
            json!({ "isError": true, "cacheControl": { "ttlSeconds": 60 } }),
            json!({ "cacheControl": { "ttlSeconds": 60, "noStore": true } }),
            json!({ "cacheControl": { "ttlSeconds": 0 } }),
            json!({ "cacheControl": { "ttlSeconds": -5 } }),
            json!({ "cacheControl": { "cacheable": false, "ttlSeconds": 60 } }),
            json!({ "cacheControl": { "ttlSeconds": 60, "scope": "global" } }),
            json!({ "content": [{ "type": "text", "text": "plain" }] }),
        ] {
            assert_eq!(parse_cache_directive(&nope), None, "must not cache: {nope}");
        }

        // Conflicting directives across cacheControl and _meta.cacheControl fail closed:
        // minimum TTL wins, session overrides shared, and any unknown scope aborts caching.
        let conflict_scope = parse_cache_directive(&json!({
            "content": [],
            "cacheControl": { "ttlSeconds": 60, "scope": "shared" },
            "_meta": { "cacheControl": { "ttlSeconds": 10, "scope": "session" } }
        }))
        .expect("conflict merges conservatively");
        assert_eq!(conflict_scope.ttl_ms, 10_000);
        assert_eq!(conflict_scope.scope, CacheScope::Session);

        assert_eq!(
            parse_cache_directive(&json!({
                "content": [],
                "cacheControl": { "ttlSeconds": 60, "scope": "shared" },
                "_meta": { "cacheControl": { "scope": "bogus" } }
            })),
            None,
            "unknown scope in secondary directive must abort caching"
        );
    }

    #[test]
    fn shared_results_require_matching_tenant_and_principal_and_explicit_read_only() {
        let entry = Entry::new(
            "acme",
            &json!({"command":"srv"}),
            crate::entry::Origin::Config,
            "",
        )
        .unwrap();
        let caller = CacheCaller {
            tenant_id: "a",
            principal_id: "alice",
            session_id: "s",
        };
        let args = json!({});
        let result = json!({"cacheControl":{"scope":"shared", "ttlSeconds":60}});
        let mut cache = ResultCache::default();
        for tool in [
            json!({}),
            json!({"annotations":{}}),
            json!({"annotations":{"readOnlyHint":"true"}}),
        ] {
            assert!(
                !cache.store_if_cacheable(&entry, &tool, "get", "pin", &args, caller, &result, 0)
            );
        }
        let tool = json!({"annotations":{"readOnlyHint":true}});
        assert!(cache.store_if_cacheable(&entry, &tool, "get", "pin", &args, caller, &result, 0));
        let mut lookup = |who| cache.lookup(&entry, "get", "pin", &args, who, 1);
        assert_eq!(
            lookup(CacheCaller {
                session_id: "other",
                ..caller
            }),
            Some(result)
        );
        assert_eq!(
            lookup(CacheCaller {
                tenant_id: "b",
                ..caller
            }),
            None
        );
        assert_eq!(
            lookup(CacheCaller {
                principal_id: "bob",
                ..caller
            }),
            None
        );
        assert_eq!(
            lookup(CacheCaller {
                principal_id: "",
                ..caller
            }),
            None
        );
        let unbound = CacheCaller {
            tenant_id: "",
            ..caller
        };
        let private = json!({"cacheControl":{"scope":"shared", "ttlSeconds":60}});
        assert!(cache.store_if_cacheable(&entry, &tool, "get", "pin", &args, unbound, &private, 0));
        assert_eq!(
            cache.lookup(&entry, "get", "pin", &args, unbound, 1),
            Some(private)
        );
        assert_eq!(
            cache.lookup(
                &entry,
                "get",
                "pin",
                &args,
                CacheCaller {
                    session_id: "other",
                    ..unbound
                },
                1
            ),
            None
        );
    }

    #[test]
    fn mutating_or_destructive_tool_annotations_block_caching() {
        assert!(!is_tool_cacheable(&json!({ "name": "get" })));
        assert!(is_tool_cacheable(
            &json!({ "name": "get", "annotations": { "readOnlyHint": true } })
        ));
        assert!(!is_tool_cacheable(
            &json!({ "name": "put", "annotations": { "readOnlyHint": false } })
        ));
        assert!(!is_tool_cacheable(
            &json!({ "name": "del", "annotations": { "destructiveHint": true } })
        ));
        assert!(!is_tool_cacheable(&json!({
            "name": "weird",
            "annotations": { "readOnlyHint": true, "destructiveHint": true }
        })));
    }

    #[test]
    fn lru_evicts_least_recently_used_and_enforces_entry_and_byte_caps() {
        let mut cache = ResultCache::with_limits(2, 64, 128);
        let k1 = key("t1", SessionScope::Session("s1".into()));
        let k2 = key("t2", SessionScope::Session("s1".into()));
        let k3 = key("t3", SessionScope::Session("s1".into()));
        assert!(cache.insert(k1.clone(), json!({"v": 1}), None, 10_000, 0));
        assert!(cache.insert(k2.clone(), json!({"v": 2}), None, 10_000, 1));
        // Touch k1 so k2 becomes least-recently-used.
        assert_eq!(cache.get(&k1, 2), Some(json!({"v": 1})));
        assert!(cache.insert(k3.clone(), json!({"v": 3}), None, 10_000, 3));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(&k2, 4), None, "k2 should be evicted as LRU");
        assert_eq!(cache.get(&k1, 4), Some(json!({"v": 1})));
        assert_eq!(cache.get(&k3, 4), Some(json!({"v": 3})));

        // Oversized entry is rejected without evicting existing entries.
        let big = json!({ "text": "x".repeat(100) });
        assert!(!cache.insert(key("big", SessionScope::Shared), big, None, 10_000, 5));
        assert_eq!(cache.len(), 2);

        // Total byte cap triggers eviction of LRU entries.
        let mut byte_cache = ResultCache::with_limits(10, 64, 50);
        let a = json!({ "a": "12345678901234567890" }); // ~28 bytes
        let b = json!({ "b": "12345678901234567890" }); // ~28 bytes -> total > 50
        assert!(byte_cache.insert(k1.clone(), a.clone(), None, 10_000, 0));
        assert!(byte_cache.insert(k2.clone(), b.clone(), None, 10_000, 1));
        assert_eq!(byte_cache.len(), 1);
        assert!(byte_cache.total_bytes() <= 50);
        assert_eq!(byte_cache.get(&k1, 2), None);
        assert_eq!(byte_cache.get(&k2, 2), Some(b));
    }

    #[test]
    fn ttl_expiry_and_invalidation_clear_entries() {
        let mut cache = ResultCache::default();
        let k = key("t1", SessionScope::Session("s1".into()));
        assert!(cache.insert(
            k.clone(),
            json!({"ok": true}),
            Some("e1".into()),
            5_000,
            1_000
        ));
        assert_eq!(cache.etag(&k, 5_999), Some("e1"));
        assert_eq!(cache.get(&k, 5_999), Some(json!({"ok": true})));
        // Monotonic expiry at 1000 + 5000 = 6000.
        assert_eq!(cache.get(&k, 6_000), None);
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.total_bytes(), 0);

        assert!(cache.insert(k.clone(), json!({"ok": 2}), None, 5_000, 6_000));
        cache.invalidate_fingerprint("fp1");
        assert!(cache.is_empty());
        assert_eq!(cache.total_bytes(), 0);
    }
}
