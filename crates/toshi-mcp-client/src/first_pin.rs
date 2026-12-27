//! One-time first-pin approval gate for brand-new unpinned MCP servers (tool-poisoning defense).
//!
//! ## Trust rule
//! - **Known matching pin:** Reuse only with valid provenance. Unattended operation requires explicit approval.
//! - **Mismatched pin:** A restart refuses the catalog; only an explicit reconnect may review it again.
//! - **Brand-new unpinned server:** the [`FirstPinHandler`] gets one compact [`FirstPinPrompt`] showing the sanitized
//!   server name, origin, tool count, capped tool preview (first 10 + `+K more`), short catalog fingerprint
//!   (`sha256:<first 12 hex>`), and explicit `⚠` audit flags when hidden characters were stripped or descriptions were
//!   truncated.
//!   - **Approve:** Records the catalog receipt in the [`PinStore`], so later connects ask nothing.
//!   - **Reject / cancel / no answer / any error:** Fails closed and saves no receipt; the caller closes the connection
//!     and registers no tool.
//!   - **Missing host, store or handler:** fails closed. An explicit [`ErrorKind::NoClient`] may bootstrap a clean,
//!     non-project server only; it never replaces a pin or authorizes unattended use.

use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use toshi_text_sanitize::sanitize_collapsed_line;

use crate::entry::{Entry, Origin};
use crate::error::{ErrorKind, McpError};
use crate::host::ClientHost;
use crate::names::quoted;
use crate::pin::CatalogAudit;

/// Maximum tool names displayed directly in the approval preview before summarizing `+K more`.
pub const MAX_PREVIEW_TOOLS: usize = 10;
/// Length of the catalog SHA-256 hex prefix displayed in the prompt.
pub const FINGERPRINT_PREFIX_LEN: usize = 12;

/// One stored receipt, and the version a rewrite of it must name.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredPin {
    /// The receipt, as [`PinStore::put`] got it.
    pub value: Value,
    /// Its version, which every write changes.
    pub version: i64,
}

/// Keeps approved receipts across restarts. A receipt holds digests only: no config, credential or tool text. Its key
/// is a digest too ([`receipt_key`]).
///
/// The store is what a pin's safety rests on: what can write it can approve a server.
pub trait PinStore: Send + Sync {
    /// The receipt under `key`; `None` when there is none. An error refuses the server: never answer `None` for a
    /// store that couldn't be read.
    fn get(&self, key: &str) -> Result<Option<StoredPin>, McpError>;

    /// Write `value` under `key` if the receipt there is still at `if_version`, or, for `None`, only if there is none.
    /// A write whose condition fails is an error ([`ErrorKind::Conflict`]), and any error refuses the server.
    fn put(&self, key: &str, value: &Value, if_version: Option<i64>) -> Result<(), McpError>;
}

/// What a person is shown before a server's catalog is first used, cleaned and bounded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstPinPrompt {
    /// Names this prompt in this process; the reply must carry it back.
    pub id: String,
    /// The server's name, cleaned.
    pub server: String,
    /// Where its entry comes from, in words.
    pub origin: String,
    /// The title, which names the server and counts its tools.
    pub title: String,
    /// What to show, a line each: who asks, the tool preview, the fingerprint, then any `⚠` warning. Show them all.
    pub lines: Vec<String>,
    /// The catalog's whole SHA-256, in lowercase hex.
    pub catalog_hash: String,
    /// What cleaning the catalog found.
    pub audit: CatalogAudit,
}

impl FirstPinPrompt {
    /// [`lines`](Self::lines) as one text.
    pub fn summary(&self) -> String {
        self.lines.join("\n")
    }
}

/// What a person decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirstPinDecision {
    /// Approve the catalog and pin it.
    Approve,
    /// Refuse it.
    Reject,
    /// Left the prompt.
    Cancel,
    /// Answered neither way.
    Unanswered,
}

/// The answer to one [`FirstPinPrompt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstPinReply {
    /// The [`FirstPinPrompt::id`] this answers. A reply to any other prompt approves nothing.
    pub prompt_id: String,
    /// The decision.
    pub decision: FirstPinDecision,
}

/// Asks a person to approve a server's catalog, on the calling thread.
pub trait FirstPinHandler: Send + Sync {
    /// The answer to `prompt`. [`ErrorKind::NoClient`] says nobody is attached, which lets a clean user-level server
    /// bootstrap; [`ErrorKind::Cancelled`] says the calling call was cancelled; any other error refuses.
    fn review(&self, prompt: &FirstPinPrompt) -> Result<FirstPinReply, McpError>;

    /// Whether nobody can answer a prompt now, by the host's own policy. While it is so, a receipt bootstrapped without
    /// a person renews no session. The default, and an error, say it is so.
    fn unattended(&self) -> Result<bool, McpError> {
        Ok(true)
    }
}

/// A review made outside a prompt, in place of [`FirstPinHandler`]: it gets the server's name, the catalog's SHA-256,
/// the raw tools and how many hidden characters they held, and an error refuses the catalog with its words.
pub type Preflight<'a> = &'a dyn Fn(&str, &str, &[Value], usize) -> Result<(), String>;

/// Successful first-pin approval outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Approval {
    /// Explicitly approved by the interactive client.
    Approved,
    /// Clean user-level first use with no attached client.
    HeadlessClean,
}

/// Refusal of an unpinned MCP server on first connect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstPinDenied {
    /// No affirmative approval, or a receipt could not be verified or saved.
    Denied(String),
    /// The caller cancelled the RPC while waiting for approval.
    Cancelled,
}

/// The key of `entry`'s receipt: the SHA-256 of its [`Entry::recipe`], the same whatever the host's policy. Hold one lock
/// per key around [`check_catalog`], so concurrent first uses of a server ask once.
pub fn receipt_key(entry: &Entry) -> String {
    crate::digest::sha256_hex(entry.recipe().as_bytes())
}

/// One digest format for first use, restart, and in-flight HTTP session replacement.
pub(crate) fn receipt(tools: &[Value], resources_hash: &str) -> Value {
    // Listing order does not affect the catalog hash, but the registry selects the first
    // occurrence of each name, so verify that choice too.
    let mut selected = std::collections::BTreeMap::new();
    for tool in tools {
        if let Some(name) = tool["name"].as_str() {
            selected
                .entry(name)
                .or_insert_with(|| crate::pin::schema_hash(tool));
        }
    }
    serde_json::json!({
        "catalog": crate::pin::catalog_hash(tools),
        "resources": resources_hash,
        "effective": crate::pin::canonical_sha256(&serde_json::json!(selected)),
    })
}

fn matching_approval(mut stored: Value, expected: &Value) -> Option<Approval> {
    let source = stored.as_object_mut()?.remove("approval")?;
    if &stored != expected {
        return None;
    }
    match source.as_str()? {
        "explicit" => Some(Approval::Approved),
        "headless_clean" => Some(Approval::HeadlessClean),
        _ => None,
    }
}

/// Session renewal can only verify a receipt, never create, promote or replace one.
pub(crate) fn renewal_matches(host: &ClientHost, key: &str, expected: &Value) -> bool {
    let Some(Ok(Some(pin))) = host.pins().map(|pins| pins.get(key)) else {
        return false;
    };
    match matching_approval(pin.value, expected) {
        Some(Approval::Approved) => true,
        Some(Approval::HeadlessClean) => host
            .first_pin()
            .is_some_and(|handler| matches!(handler.unattended(), Ok(false))),
        None => false,
    }
}

/// How [`check_catalog`] accepted a catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Receipt {
    /// It is the one already approved.
    Matched,
    /// It was approved now. Only this supersedes approvals held elsewhere: retire every other instance of the entry.
    Written,
}

/// Check a server's raw catalog against its receipt, asking for approval when there is none, before publishing any of
/// it. `tools` are as listed, `resources_hash` is the [`resources_hash`](crate::pin::resources_hash) of the raw
/// resources and `stats` what [`sanitize_resources`](crate::pin::sanitize_resources) then did to them. Only
/// [`Review::Reconnect`] may ask about a changed receipt. It stores no config, credential or tool text.
pub fn check_catalog(
    host: Option<&ClientHost>,
    entry: &Entry,
    tools: &[Value],
    resources_hash: &str,
    stats: crate::pin::ResourceSanitizeStats,
    review: Review,
    preflight: Option<Preflight<'_>>,
) -> Result<Receipt, FirstPinDenied> {
    let deny =
        |why: &str| FirstPinDenied::Denied(format!("MCP server {}: {why}", quoted(&entry.name)));
    let host = host.ok_or_else(|| deny("first-pin approval requires a host"))?;
    if entry.project_scoped && entry.project_scope.is_empty() {
        return Err(deny("project identity is unavailable"));
    }
    let pins = host
        .pins()
        .ok_or_else(|| deny("first-pin approval requires a pin store"))?;
    let key = receipt_key(entry);
    let mut receipt = receipt(tools, resources_hash);
    let prior = pins
        .get(&key)
        .map_err(|_| deny("cannot read catalog pin"))?;
    let version = if let Some(pin) = prior {
        match matching_approval(pin.value, &receipt) {
            Some(Approval::Approved) => return Ok(Receipt::Matched),
            Some(Approval::HeadlessClean)
                if preflight.is_none() && !entry.unattended && review == Review::FirstUse =>
            {
                return Ok(Receipt::Matched);
            }
            None if preflight.is_none() && review == Review::FirstUse => {
                return Err(deny(
                    "catalog differs from the approved pin; reconnect to review",
                ));
            }
            _ => {}
        }
        Some(pin.version)
    } else {
        None
    };
    if entry.unattended {
        return Err(deny(
            "unattended operation requires a matching explicitly approved pin",
        ));
    }
    let mut audit = crate::pin::audit_catalog(tools);
    audit.hidden_chars_stripped += stats.stripped;
    audit.truncated_tool_descriptions += stats.truncated;
    let catalog = receipt["catalog"]
        .as_str()
        .ok_or_else(|| deny("missing catalog digest"))?;
    let approval = if let Some(confirm) = preflight {
        confirm(&entry.name, catalog, tools, audit.hidden_chars_stripped)
            .map_err(FirstPinDenied::Denied)?;
        Approval::Approved
    } else {
        approve(host.first_pin().map(AsRef::as_ref), entry, catalog, &audit)?
    };
    if approval == Approval::HeadlessClean && version.is_some() {
        return Err(deny("a changed catalog requires explicit approval"));
    }
    receipt["approval"] = match approval {
        Approval::Approved => "explicit",
        Approval::HeadlessClean => "headless_clean",
    }
    .into();
    pins.put(&key, &receipt, version)
        .map_err(|_| deny("cannot save catalog pin"))?;
    Ok(Receipt::Written)
}

/// Why a catalog is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Review {
    /// The server is used, so a catalog that differs from its receipt is refused.
    FirstUse,
    /// A person asked to connect the server again, so a changed catalog may be approved in place of the old.
    Reconnect,
}

/// Request one-time approval for an unpinned MCP server entry before pinning and exposing its tools.
pub fn approve(
    handler: Option<&dyn FirstPinHandler>,
    entry: &Entry,
    catalog_hash: &str,
    audit: &CatalogAudit,
) -> Result<Approval, FirstPinDenied> {
    let Some(handler) = handler else {
        return Err(FirstPinDenied::Denied(headless_refusal_message(
            entry, audit,
        )));
    };
    let prompt = build_prompt(entry, catalog_hash, audit);
    match handler.review(&prompt) {
        Ok(reply) => interpret_reply(entry, &prompt.id, &reply),
        Err(err) if err.kind == ErrorKind::Cancelled => Err(FirstPinDenied::Cancelled),
        Err(err) if err.kind == ErrorKind::NoClient => {
            if entry.project_scoped
                || audit.is_suspicious()
                || matches!(entry.origin, Origin::Added)
            {
                Err(FirstPinDenied::Denied(headless_refusal_message(
                    entry, audit,
                )))
            } else {
                Ok(Approval::HeadlessClean)
            }
        }
        Err(_) => Err(FirstPinDenied::Denied(format!(
            "MCP server {} requires first-pin approval before exposing its tools",
            quoted(&entry.name)
        ))),
    }
}

fn headless_refusal_message(entry: &Entry, audit: &CatalogAudit) -> String {
    let mut reasons = vec!["no matching approved pin".to_string()];
    if entry.project_scoped {
        reasons.push("project-scoped configuration".to_string());
    }
    if audit.hidden_chars_stripped > 0 {
        reasons.push(format!(
            "{} hidden/control characters stripped",
            audit.hidden_chars_stripped
        ));
    }
    if audit.truncated_tool_descriptions > 0 || audit.truncated_param_descriptions > 0 {
        reasons.push(format!(
            "{} oversized descriptions truncated",
            audit.truncated_tool_descriptions + audit.truncated_param_descriptions
        ));
    }
    format!(
        "MCP server {} requires interactive first-pin approval ({}) and no client is attached",
        quoted(&entry.name),
        reasons.join(", ")
    )
}

fn next_prompt_id() -> String {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    format!(
        "mcp-first-pin-{:016x}",
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    )
}

fn origin_label(entry: &Entry) -> String {
    if entry.project_scoped {
        return match &entry.origin {
            Origin::Plugin(id) => {
                format!("project plugin {}", sanitize_collapsed_line(id, 64))
            }
            Origin::Config => "project config".to_string(),
            Origin::Added => "project session".to_string(),
        };
    }
    match &entry.origin {
        Origin::Config => "config".to_string(),
        Origin::Plugin(id) => format!("plugin {}", sanitize_collapsed_line(id, 64)),
        Origin::Added => "runtime".to_string(),
    }
}

fn tool_preview(tool_names: &[String]) -> String {
    if tool_names.is_empty() {
        return "(none)".to_string();
    }
    let shown: Vec<String> = tool_names
        .iter()
        .take(MAX_PREVIEW_TOOLS)
        .map(|name| {
            let clean = sanitize_collapsed_line(name, 64);
            if clean.is_empty() {
                "<unnamed>".to_string()
            } else {
                clean
            }
        })
        .collect();
    let remaining = tool_names.len().saturating_sub(MAX_PREVIEW_TOOLS);
    if remaining > 0 {
        format!("{}, +{remaining} more", shown.join(", "))
    } else {
        shown.join(", ")
    }
}

/// Build the compact one-time prompt for an unpinned MCP server.
pub fn build_prompt(entry: &Entry, catalog_hash: &str, audit: &CatalogAudit) -> FirstPinPrompt {
    let server = {
        let cleaned = sanitize_collapsed_line(&entry.name, 64);
        if cleaned.is_empty() {
            "unknown-mcp-server".to_string()
        } else {
            cleaned
        }
    };
    let tool_word = if audit.tool_count == 1 {
        "1 tool".to_string()
    } else {
        format!("{} tools", audit.tool_count)
    };
    let origin = origin_label(entry);
    let short_fp: String = catalog_hash.chars().take(FINGERPRINT_PREFIX_LEN).collect();
    let preview = tool_preview(&audit.tool_names);

    let mut lines = vec![
        format!("MCP server \"{server}\" ({origin}) wants to register {tool_word}"),
        format!("Tools: {preview}"),
        format!("Catalog fingerprint: sha256:{short_fp}"),
    ];
    if audit.hidden_chars_stripped > 0 {
        lines.push(format!(
            "⚠ stripped {} hidden characters from tool/schema metadata",
            audit.hidden_chars_stripped
        ));
    }
    let truncated_total = audit.truncated_tool_descriptions + audit.truncated_param_descriptions;
    if truncated_total > 0 {
        lines.push(format!(
            "⚠ truncated {truncated_total} oversized descriptions ({} tool, {} parameter)",
            audit.truncated_tool_descriptions, audit.truncated_param_descriptions
        ));
    }

    FirstPinPrompt {
        id: next_prompt_id(),
        title: format!("Approve MCP server \"{server}\" ({tool_word})"),
        server,
        origin,
        lines,
        catalog_hash: catalog_hash.to_string(),
        audit: audit.clone(),
    }
}

fn interpret_reply(
    entry: &Entry,
    prompt_id: &str,
    reply: &FirstPinReply,
) -> Result<Approval, FirstPinDenied> {
    if reply.prompt_id != prompt_id {
        return Err(FirstPinDenied::Denied(
            "MCP first-pin reply did not match the request".into(),
        ));
    }
    let why = match reply.decision {
        FirstPinDecision::Approve => return Ok(Approval::Approved),
        FirstPinDecision::Reject => "rejected",
        FirstPinDecision::Cancel => "cancelled",
        FirstPinDecision::Unanswered => "not granted",
    };
    Err(FirstPinDenied::Denied(format!(
        "MCP server {} first-pin approval was {why}",
        quoted(&entry.name)
    )))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn tool_preview_caps_at_ten_names_and_sanitizes() {
        let names: Vec<String> = (1..=13)
            .map(|i| format!("\x1b[31mtool_{i}\x1b[0m\u{202E}"))
            .collect();
        let preview = tool_preview(&names);
        assert!(preview.contains("tool_1, tool_2"));
        assert!(preview.contains("tool_10, +3 more"));
        assert!(!preview.contains("tool_11"));
        assert!(!preview.contains('\x1b'));
        assert!(!preview.contains('\u{202E}'));
    }

    #[test]
    fn headless_refusal_names_project_and_suspicious_signals() {
        let mut entry =
            Entry::new("acme", &json!({ "command": "srv" }), Origin::Config, "").unwrap();
        entry.project_scoped = true;
        let audit = CatalogAudit {
            tool_count: 2,
            hidden_chars_stripped: 5,
            truncated_tool_descriptions: 1,
            truncated_param_descriptions: 2,
            tool_names: vec!["a".into(), "b".into()],
        };
        let msg = headless_refusal_message(&entry, &audit);
        assert!(msg.contains("project-scoped"));
        assert!(msg.contains("5 hidden/control characters stripped"));
        assert!(msg.contains("3 oversized descriptions truncated"));
    }
}
