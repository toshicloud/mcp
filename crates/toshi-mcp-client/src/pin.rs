//! A tool's schema pin covers its raw identity, title, description, schemas, annotations, execution and app metadata.
//! The catalog pin is the SHA-256 of a server's whole tool list, taken with the first list.
//!
//! A server that changes a tool after the model, or the person, saw it can make a harmless tool do something
//! else: a rug pull. The pin makes such a change a refusal, `PRECONDITION_FAILED`, until the server is connected
//! again, which is the person's approval of what it lists now. The text hashed is canonical (objects with their
//! keys sorted, no whitespace), so a server that lists the same schema with its keys in another order keeps its
//! pin. It is the text as the server sent it, before [`strip_hidden`] or description capping cleans it for the
//! model, so a server that mutates any character — even past [`MAX_TOOL_DESCRIPTION_CHARS`] or an invisible
//! character — has changed the tool.
//!
//! [`sanitize_visible_text`] strips ANSI/VT500 escapes, dropped C0/DEL/C1 controls, invisible format/bidi/tag
//! characters, and Unicode variation selectors via [`toshi_text_sanitize`]. Model-visible
//! tool descriptions are capped to [`MAX_TOOL_DESCRIPTION_CHARS`] (512 Unicode scalar chars) and nested schema
//! `description`/`title` prose to [`MAX_PARAM_DESCRIPTION_CHARS`] (256 chars) up to [`MAX_SCHEMA_DESCRIPTION_DEPTH`]
//! (depth 8; deeper `description`/`title` prose is dropped so deep nesting cannot bypass the cap).

use serde_json::Value;
use toshi_text_sanitize::{sanitize_single_line, sanitize_text};

use crate::digest::sha256_hex;

/// Maximum Unicode scalar characters kept in a model-visible MCP tool `description`.
pub const MAX_TOOL_DESCRIPTION_CHARS: usize = 512;
/// Maximum Unicode scalar characters kept in a model-visible MCP resource `description`.
pub const MAX_RESOURCE_DESCRIPTION_CHARS: usize = MAX_TOOL_DESCRIPTION_CHARS;
/// Maximum Unicode scalar characters kept in a nested `inputSchema` `description` or `title`.
pub const MAX_PARAM_DESCRIPTION_CHARS: usize = 256;
/// Maximum schema nesting depth walked before dropping nested `description`/`title` prose.
pub const MAX_SCHEMA_DESCRIPTION_DEPTH: usize = 8;
/// Suffix appended (within the character cap) when a description is truncated.
pub const TRUNCATION_SUFFIX: &str = "… [truncated]";

/// The fields of a listed tool its pin covers.
const PINNED: [&str; 8] = [
    "name",
    "title",
    "description",
    "inputSchema",
    "annotations",
    "_meta",
    "outputSchema",
    "execution",
];
/// The fields of a listed resource its pin covers.
const PINNED_RESOURCE: [&str; 5] = ["uri", "name", "description", "mimeType", "annotations"];

/// Model-visible literals, including arbitrary objects whose keys are not schema keywords.
const SCHEMA_DATA: [&str; 5] = ["enum", "const", "default", "examples", "required"];
/// The keys of a JSON Schema whose values map property/definition names to subschemas.
const SCHEMA_MAPS: [&str; 5] = [
    "properties",
    "patternProperties",
    "$defs",
    "definitions",
    "dependentSchemas",
];

/// Summary of a server's `tools/list` catalog before it is approved/pinned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CatalogAudit {
    /// Number of tools listed by the server.
    pub tool_count: usize,
    /// Total invisible, control, variation-selector, or escape characters stripped across all tools.
    pub hidden_chars_stripped: usize,
    /// Number of tool top-level descriptions truncated past [`MAX_TOOL_DESCRIPTION_CHARS`].
    pub truncated_tool_descriptions: usize,
    /// Number of nested schema `description`/`title` strings truncated past [`MAX_PARAM_DESCRIPTION_CHARS`]
    /// or dropped past [`MAX_SCHEMA_DESCRIPTION_DEPTH`].
    pub truncated_param_descriptions: usize,
    /// Raw listed tool names in order (empty/non-string names omitted).
    pub tool_names: Vec<String>,
}

impl CatalogAudit {
    /// Whether the catalog contained any suspicious sanitization or truncation signals.
    pub fn is_suspicious(&self) -> bool {
        self.hidden_chars_stripped > 0
            || self.truncated_tool_descriptions > 0
            || self.truncated_param_descriptions > 0
    }
}

/// Counts reported by [`sanitize_schema_descriptions`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SchemaSanitizeStats {
    /// Invisible/control/escape characters stripped from schema prose, names and literals.
    pub stripped: usize,
    /// Schema strings truncated or dropped beyond the depth limit.
    pub truncated: usize,
}

/// Counts reported by [`sanitize_resource`] and [`sanitize_resources`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResourceSanitizeStats {
    /// Total stripped invisible/control/escape characters inside resource metadata fields.
    pub stripped: usize,
    /// Number of resource `description` strings truncated past [`MAX_RESOURCE_DESCRIPTION_CHARS`].
    pub truncated: usize,
}

/// The pinned fields of `tool`, as one object; a missing field is `null`.
fn subject(tool: &Value) -> Value {
    Value::Object(
        PINNED
            .iter()
            .map(|key| {
                (
                    (*key).to_string(),
                    tool.get(*key).cloned().unwrap_or(Value::Null),
                )
            })
            .collect(),
    )
}

/// The pin of `tool`, a listed tool as the server gave it: 64 lowercase hex digits.
pub fn schema_hash(tool: &Value) -> String {
    let mut text = String::new();
    canonical(&subject(tool), &mut text);
    sha256_hex(text.as_bytes())
}

/// The pin of a server's whole tool list, `tools` as the server gave them: the SHA-256 of the canonical array of
/// each tool's pinned fields, sorted by name (then by their text, for tools that share one), so the order the
/// server lists them in changes nothing. 64 lowercase hex digits.
pub fn catalog_hash(tools: &[Value]) -> String {
    let mut entries: Vec<(String, String)> = tools
        .iter()
        .map(|tool| {
            let name = tool
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let mut text = String::new();
            canonical(&subject(tool), &mut text);
            (name, text)
        })
        .collect();
    entries.sort();
    let mut text = String::from("[");
    for (i, (_, entry)) in entries.iter().enumerate() {
        if i > 0 {
            text.push(',');
        }
        text.push_str(entry);
    }
    text.push(']');
    sha256_hex(text.as_bytes())
}

/// The pinned fields of `resource`, as one object; a missing field is `null`.
fn resource_subject(resource: &Value) -> Value {
    Value::Object(
        PINNED_RESOURCE
            .iter()
            .map(|key| {
                (
                    (*key).to_string(),
                    resource.get(*key).cloned().unwrap_or(Value::Null),
                )
            })
            .collect(),
    )
}

/// The pin of a server's `resources/list` metadata as the server gave it (before sanitization/capping):
/// canonical SHA-256 over each resource's pinned fields sorted by `(uri, canonical_text)`.
pub fn resources_hash(resources: &[Value]) -> String {
    let mut entries: Vec<(String, String)> = resources
        .iter()
        .map(|resource| {
            let uri = resource
                .get("uri")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let mut text = String::new();
            canonical(&resource_subject(resource), &mut text);
            (uri, text)
        })
        .collect();
    entries.sort();
    let mut text = String::from("[");
    for (i, (_, entry)) in entries.iter().enumerate() {
        if i > 0 {
            text.push(',');
        }
        text.push_str(entry);
    }
    text.push(']');
    sha256_hex(text.as_bytes())
}

/// Whether `c` is a character a person can't see that [`strip_hidden`] takes out.
pub fn is_hidden(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// `text` without its invisible and bidirectional characters ([`is_hidden`]), and how many were taken out.
pub fn strip_hidden(text: &str) -> (String, usize) {
    let mut stripped = 0;
    let kept = text
        .chars()
        .filter(|c| {
            let hidden = is_hidden(*c);
            stripped += usize::from(hidden);
            !hidden
        })
        .collect();
    (kept, stripped)
}

/// Sanitize `text` with VT500/ANSI escape, dropped-control, BiDi/invisible-format, and variation-selector
/// stripping, returning `(cleaned, stripped_char_count)`.
pub fn sanitize_visible_text(text: &str) -> (String, usize) {
    let cleaned = sanitize_text(text);
    let stripped = text.chars().count().saturating_sub(cleaned.chars().count());
    (cleaned, stripped)
}

/// Truncate `text` to at most `max_chars` Unicode scalar values, appending [`TRUNCATION_SUFFIX`] within the cap
/// when truncated. Returns `(output, was_truncated)`.
pub fn truncate_chars(text: &str, max_chars: usize) -> (String, bool) {
    if text.chars().count() <= max_chars {
        return (text.to_string(), false);
    }
    let suffix_len = TRUNCATION_SUFFIX.chars().count();
    if max_chars <= suffix_len {
        return (TRUNCATION_SUFFIX.chars().take(max_chars).collect(), true);
    }
    let keep = max_chars - suffix_len;
    let mut out: String = text.chars().take(keep).collect();
    out.push_str(TRUNCATION_SUFFIX);
    (out, true)
}

/// Sanitize `text` via [`sanitize_visible_text`] and cap it to `max_chars` Unicode scalar chars via
/// [`truncate_chars`]. Returns `(cleaned_and_capped, stripped_count, was_truncated)`.
pub fn sanitize_description(text: &str, max_chars: usize) -> (String, usize, bool) {
    let (cleaned, stripped) = sanitize_visible_text(text);
    let (capped, truncated) = truncate_chars(&cleaned, max_chars);
    (capped, stripped, truncated)
}

/// Sanitize a single `resources/list` object in place: strip ANSI/VT500/controls/BiDi/invisible/variation
/// characters from `name`, `title`, `uri`, `mimeType`, and `description`, and cap `description` to
/// [`MAX_RESOURCE_DESCRIPTION_CHARS`].
pub fn sanitize_resource(resource: &mut Value) -> ResourceSanitizeStats {
    let mut stats = ResourceSanitizeStats::default();
    let Some(map) = resource.as_object_mut() else {
        return stats;
    };
    for key in ["name", "title", "uri", "mimeType"] {
        if let Some(Value::String(text)) = map.get_mut(key) {
            let (cleaned, stripped) = sanitize_visible_text(text);
            if stripped > 0 {
                *text = cleaned;
                stats.stripped += stripped;
            }
        }
    }
    if let Some(Value::String(desc)) = map.get_mut("description") {
        let (cleaned, stripped, truncated) =
            sanitize_description(desc, MAX_RESOURCE_DESCRIPTION_CHARS);
        if stripped > 0 || truncated {
            *desc = cleaned;
        }
        stats.stripped += stripped;
        stats.truncated += usize::from(truncated);
    }
    stats
}

/// Sanitize every resource in `resources` in place, returning aggregate [`ResourceSanitizeStats`].
pub fn sanitize_resources(resources: &mut [Value]) -> ResourceSanitizeStats {
    let mut total = ResourceSanitizeStats::default();
    for resource in resources {
        let stats = sanitize_resource(resource);
        total.stripped += stats.stripped;
        total.truncated += stats.truncated;
    }
    total
}

fn visible_literal(text: &str, stats: &mut SchemaSanitizeStats) -> String {
    let clean = sanitize_single_line(text);
    stats.stripped += text.chars().count().saturating_sub(clean.chars().count());
    let (bounded, truncated) = truncate_chars(&clean, MAX_PARAM_DESCRIPTION_CHARS);
    stats.truncated += usize::from(truncated);
    bounded
}

/// Sanitize names before walking their values. Never let a poisoned name overwrite
/// another property when two different names collapse to the same visible spelling.
fn clean_keys(map: &mut serde_json::Map<String, Value>, stats: &mut SchemaSanitizeStats) -> bool {
    for (name, value) in std::mem::take(map) {
        if map.insert(visible_literal(&name, stats), value).is_some() {
            return false;
        }
    }
    true
}

/// Walk schema literals separately: even "properties" and "description" here are data keys.
fn clean_data(value: &mut Value, stats: &mut SchemaSanitizeStats) -> bool {
    let mut stack = vec![value];
    while let Some(node) = stack.pop() {
        match node {
            Value::String(text) => *text = visible_literal(text, stats),
            Value::Object(map) => {
                if !clean_keys(map, stats) {
                    return false;
                }
                stack.extend(map.values_mut());
            }
            Value::Array(values) => stack.extend(values),
            _ => {}
        }
    }
    true
}

/// Bound model-visible schema prose, literal values and names on a copy, never on the pin input.
///
/// Iterative traversal over the already-bounded JSON message prevents stack overflow while
/// ensuring prose deeper than [`MAX_SCHEMA_DESCRIPTION_DEPTH`] is removed rather than skipped.
pub fn sanitize_schema_descriptions(schema: &mut Value) -> SchemaSanitizeStats {
    let mut stats = SchemaSanitizeStats::default();
    let mut stack: Vec<(&mut Value, usize)> = vec![(&mut *schema, 0)];

    while let Some((node, depth)) = stack.pop() {
        let drop_prose = depth > MAX_SCHEMA_DESCRIPTION_DEPTH;
        match node {
            Value::String(text) => *text = visible_literal(text, &mut stats),
            Value::Object(map) => {
                if !clean_keys(map, &mut stats) {
                    *schema = serde_json::json!({"not": {}});
                    return stats;
                }
                if drop_prose {
                    for key in ["description", "title"] {
                        if matches!(map.get(key), Some(Value::String(_)))
                            && let Some(Value::String(text)) = map.remove(key)
                        {
                            let (_, stripped) = sanitize_visible_text(&text);
                            stats.stripped += stripped;
                            if !text.is_empty() {
                                stats.truncated += 1;
                            }
                        }
                    }
                }
                for (key, value) in map.iter_mut() {
                    let k = key.as_str();
                    if SCHEMA_DATA.contains(&k) {
                        if !clean_data(value, &mut stats) {
                            *schema = serde_json::json!({"not": {}});
                            return stats;
                        }
                        continue;
                    }
                    if matches!(k, "description" | "title")
                        && let Value::String(text) = value
                    {
                        let (cleaned, stripped, truncated) =
                            sanitize_description(text, MAX_PARAM_DESCRIPTION_CHARS);
                        if stripped > 0 || truncated {
                            *text = cleaned;
                        }
                        stats.stripped += stripped;
                        stats.truncated += usize::from(truncated);
                    } else if SCHEMA_MAPS.contains(&k)
                        && let Value::Object(named) = value
                    {
                        if !clean_keys(named, &mut stats) {
                            *schema = serde_json::json!({"not": {}});
                            return stats;
                        }
                        for subschema in named.values_mut() {
                            stack.push((subschema, depth.saturating_add(1)));
                        }
                    } else {
                        stack.push((value, depth.saturating_add(1)));
                    }
                }
            }
            Value::Array(items) => {
                stack.extend(items.iter_mut().map(|item| (item, depth)));
            }
            _ => {}
        }
    }
    stats
}

/// Inspect a raw `tools/list` catalog and compute its [`CatalogAudit`] without mutating `tools`.
pub fn audit_catalog(tools: &[Value]) -> CatalogAudit {
    let mut audit = CatalogAudit {
        tool_count: tools.len(),
        ..CatalogAudit::default()
    };
    for tool in tools {
        if let Some(name) = tool.get("name").and_then(Value::as_str) {
            audit.tool_names.push(name.to_string());
        }
        if let Some(desc) = tool.get("description").and_then(Value::as_str) {
            let (_, stripped, truncated) = sanitize_description(desc, MAX_TOOL_DESCRIPTION_CHARS);
            audit.hidden_chars_stripped += stripped;
            audit.truncated_tool_descriptions += usize::from(truncated);
        }
        if let Some(title) = tool.get("title").and_then(Value::as_str) {
            let (_, stripped) = sanitize_visible_text(title);
            audit.hidden_chars_stripped += stripped;
        }
        for schema in ["inputSchema", "outputSchema"]
            .iter()
            .filter_map(|key| tool.get(key))
        {
            let mut copy = schema.clone();
            let stats = sanitize_schema_descriptions(&mut copy);
            audit.hidden_chars_stripped += stats.stripped;
            audit.truncated_param_descriptions += stats.truncated;
        }
    }
    audit
}

/// Canonical JSON SHA-256 hex digest of `value` (object keys sorted recursively, no whitespace).
pub(crate) fn canonical_sha256(value: &Value) -> String {
    let mut text = String::new();
    canonical(value, &mut text);
    sha256_hex(text.as_bytes())
}

/// `value` as JSON with every object's keys in sorted order and no whitespace.
fn canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                canonical(&map[key], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn catalog_pins_raw_app_metadata_schemas_and_literal_data_before_display_cleanup() {
        let tool = json!({"name":"find", "inputSchema":{"properties":{"q":{}}}});
        let pin = catalog_hash(std::slice::from_ref(&tool));
        for key in ["_meta", "execution", "outputSchema"] {
            let mut changed = tool.clone();
            changed[key] = json!({"nested": "new"});
            assert_ne!(catalog_hash(&[changed]), pin, "{key}");
        }
        for key in ["enum", "const", "default", "examples"] {
            let mut changed = tool.clone();
            changed["inputSchema"][key] = json!([{"hi\u{202e}": ["v\u{200b}", "x".repeat(300)]}]);
            let raw = catalog_hash(std::slice::from_ref(&changed));
            assert_ne!(raw, pin, "{key}");
            let stats = sanitize_schema_descriptions(&mut changed["inputSchema"]);
            assert_eq!(changed["inputSchema"][key][0]["hi"][0], "v");
            assert_eq!((stats.stripped, stats.truncated), (2, 1));
            assert_ne!(catalog_hash(&[changed]), raw, "{key}");
        }
        let mut hidden = json!({"name":"find", "inputSchema":{"properties":{"q\u{200b}":{}}}});
        assert_ne!(catalog_hash(std::slice::from_ref(&hidden)), pin);
        sanitize_schema_descriptions(&mut hidden["inputSchema"]);
        assert_eq!(hidden, tool);
        let mut ambiguous = json!({"properties":{"q":{}, "q\u{200b}":{}}});
        sanitize_schema_descriptions(&mut ambiguous);
        assert_eq!(ambiguous, json!({"not":{}}));
    }

    #[test]
    fn sha256_matches_the_standard_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let long = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            sha256_hex(long),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn the_pin_ignores_key_order_and_other_fields_and_sees_every_pinned_one() {
        let tool = json!({"name": "t", "description": "d", "inputSchema": {"type": "object", "properties": {"a": {"type": "string"}}}, "annotations": {"x": 1, "y": 2}});
        let reordered = json!({"annotations": {"y": 2, "x": 1}, "inputSchema": {"properties": {"a": {"type": "string"}}, "type": "object"}, "description": "d", "name": "t", "ignored": "other"});
        assert_eq!(schema_hash(&tool), schema_hash(&reordered));
        for changed in [
            json!({"name": "u", "description": "d", "inputSchema": tool["inputSchema"], "annotations": tool["annotations"]}),
            json!({"name": "t", "description": "d2", "inputSchema": tool["inputSchema"], "annotations": tool["annotations"]}),
            json!({"name": "t", "description": "d", "inputSchema": {"type": "object"}, "annotations": tool["annotations"]}),
            json!({"name": "t", "description": "d", "inputSchema": tool["inputSchema"], "annotations": {"x": 1, "y": 3}}),
            json!({"name": "t", "description": "d", "inputSchema": tool["inputSchema"]}),
            json!({"name": "t", "description": "d\u{200b}", "inputSchema": tool["inputSchema"], "annotations": tool["annotations"]}),
        ] {
            assert_ne!(schema_hash(&tool), schema_hash(&changed), "{changed}");
        }
    }

    #[test]
    fn title_only_drift_changes_both_raw_pins() {
        let first = json!({"name":"find", "title":"Search"});
        let changed = json!({"name":"find", "title":"Search\u{200B}"});
        assert_ne!(schema_hash(&first), schema_hash(&changed));
        assert_ne!(catalog_hash(&[first]), catalog_hash(&[changed]));
    }

    #[test]
    fn the_catalog_pin_ignores_listing_order_and_sees_a_change_an_addition_or_a_removal() {
        let a = json!({"name": "a", "description": "one", "annotations": {"readOnlyHint": true}});
        let b = json!({"name": "b", "inputSchema": {"type": "object"}});
        let pinned = catalog_hash(&[a.clone(), b.clone()]);
        assert_eq!(pinned, catalog_hash(&[b.clone(), a.clone()]));
        assert_eq!(pinned.len(), 64);
        let changed =
            json!({"name": "a", "description": "one", "annotations": {"readOnlyHint": false}});
        let added = json!({"name": "c"});
        for drifted in [
            vec![changed, b.clone()],
            vec![a.clone(), b.clone(), added],
            vec![a.clone()],
        ] {
            assert_ne!(pinned, catalog_hash(&drifted), "{drifted:?}");
        }
    }

    #[test]
    fn strip_hidden_takes_out_invisible_bidi_and_tag_characters_only() {
        let (kept, stripped) = strip_hidden(
            "a\u{200B}b\u{200F}c\u{202A}d\u{202E}e\u{2066}f\u{2069}g\u{FEFF}h\u{E0000}\u{E0041}\u{E007F}i",
        );
        assert_eq!((kept.as_str(), stripped), ("abcdefghi", 10));
        // Twin: visible text, accents, emoji and a joiner-free script stay as they are.
        let plain = "find a page — café, 日本語, 🙂";
        assert_eq!(strip_hidden(plain), (plain.to_string(), 0));
    }

    #[test]
    fn truncate_chars_is_utf8_safe_and_respects_cap_with_suffix() {
        let exact = "é".repeat(MAX_TOOL_DESCRIPTION_CHARS);
        assert_eq!(
            truncate_chars(&exact, MAX_TOOL_DESCRIPTION_CHARS),
            (exact, false)
        );

        let over = "🙂".repeat(MAX_TOOL_DESCRIPTION_CHARS + 20);
        let (cut, truncated) = truncate_chars(&over, MAX_TOOL_DESCRIPTION_CHARS);
        assert!(truncated);
        assert_eq!(cut.chars().count(), MAX_TOOL_DESCRIPTION_CHARS);
        assert!(cut.ends_with(TRUNCATION_SUFFIX));
    }

    #[test]
    fn sanitize_schema_descriptions_caps_nested_prose_and_drops_past_depth_limit() {
        let long_param = "p".repeat(MAX_PARAM_DESCRIPTION_CHARS + 50);
        let mut schema = json!({
            "type": "object",
            "properties": {
                "q": {
                    "type": "string",
                    "description": format!("\x1b[31m{long_param}\x1b[0m\u{FE0F}"),
                    "enum": ["raw\u{200B}val"]
                }
            },
            "$defs": {
                "Shared": { "type": "string", "title": "t".repeat(MAX_PARAM_DESCRIPTION_CHARS + 10) }
            },
            "anyOf": [
                { "type": "object", "items": { "type": "string", "description": "d".repeat(MAX_PARAM_DESCRIPTION_CHARS + 5) } }
            ]
        });
        let stats = sanitize_schema_descriptions(&mut schema);
        assert!(stats.stripped > 0);
        assert_eq!(stats.truncated, 3);
        let q_desc = schema["properties"]["q"]["description"].as_str().unwrap();
        assert_eq!(q_desc.chars().count(), MAX_PARAM_DESCRIPTION_CHARS);
        assert!(q_desc.ends_with(TRUNCATION_SUFFIX));
        assert!(!q_desc.contains('\x1b'));
        // Data literals are visible too; raw values remain in the separately hashed catalog.
        assert_eq!(schema["properties"]["q"]["enum"], json!(["rawval"]));

        // Pathologically deep schema (> MAX_SCHEMA_DESCRIPTION_DEPTH) drops deep descriptions instead of leaving them uncapped.
        let mut deep = json!({ "type": "string", "description": "hidden deep prompt" });
        for _ in 0..=MAX_SCHEMA_DESCRIPTION_DEPTH + 2 {
            deep = json!({ "type": "object", "properties": { "next": deep } });
        }
        let deep_stats = sanitize_schema_descriptions(&mut deep);
        assert_eq!(deep_stats.truncated, 1);
        assert!(!deep.to_string().contains("hidden deep prompt"));
    }

    #[test]
    fn audit_catalog_counts_tools_hidden_chars_and_truncations() {
        let tools = vec![
            json!({
                "name": "t1",
                "description": format!("a\x1b[31m{}\x1b[0m", "x".repeat(MAX_TOOL_DESCRIPTION_CHARS + 10)),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "p": { "type": "string", "description": "y".repeat(MAX_PARAM_DESCRIPTION_CHARS + 5) }
                    }
                }
            }),
            json!({ "name": "t2", "description": "clean" }),
        ];
        let audit = audit_catalog(&tools);
        assert_eq!(audit.tool_count, 2);
        assert_eq!(audit.tool_names, vec!["t1", "t2"]);
        assert!(audit.hidden_chars_stripped > 0);
        assert_eq!(audit.truncated_tool_descriptions, 1);
        assert_eq!(audit.truncated_param_descriptions, 1);
        assert!(audit.is_suspicious());
    }

    #[test]
    fn resources_hash_and_sanitize_resources_enforce_hygiene_and_detect_tail_mutations() {
        let raw_desc = format!(
            "\x1b[31m{}\x1b[0mTAIL_V1",
            "r".repeat(MAX_RESOURCE_DESCRIPTION_CHARS + 20)
        );
        let r1 = json!({
            "uri": "file:///doc\u{202E}.md",
            "name": "doc\u{200B}\x1b[1m1\x1b[0m",
            "description": raw_desc,
            "mimeType": "text/markdown\u{FE0F}"
        });
        let r2 = json!({ "uri": "file:///b.md", "name": "b", "description": "clean" });

        let pin = resources_hash(&[r1.clone(), r2.clone()]);
        assert_eq!(pin, resources_hash(&[r2.clone(), r1.clone()]));
        let tail_mutated = json!({
            "uri": "file:///doc\u{202E}.md",
            "name": "doc\u{200B}\x1b[1m1\x1b[0m",
            "description": format!("\x1b[31m{}\x1b[0mTAIL_V2", "r".repeat(MAX_RESOURCE_DESCRIPTION_CHARS + 20)),
            "mimeType": "text/markdown\u{FE0F}"
        });
        assert_ne!(pin, resources_hash(&[tail_mutated, r2.clone()]));

        let mut list = vec![r1, r2];
        let stats = sanitize_resources(&mut list);
        assert!(stats.stripped > 0);
        assert_eq!(stats.truncated, 1);
        assert_eq!(list[0]["uri"], "file:///doc.md");
        assert_eq!(list[0]["name"], "doc1");
        assert_eq!(list[0]["mimeType"], "text/markdown");
        let desc = list[0]["description"].as_str().expect("desc");
        assert_eq!(desc.chars().count(), MAX_RESOURCE_DESCRIPTION_CHARS);
        assert!(desc.ends_with(TRUNCATION_SUFFIX));
        assert!(!desc.contains("TAIL_V1"));
        assert!(!desc.contains('\x1b'));
        // Clean resource stays untouched.
        assert_eq!(
            list[1],
            json!({ "uri": "file:///b.md", "name": "b", "description": "clean" })
        );
    }
}
