//! The tools the servers' cached lists make, each a JSON definition named `mcp__<server>__<tool>`.
//!
//! A listed tool is registered unless its name breaks the tool-name rule, its entry or the process disabled it, or
//! its registry name is already taken: a duplicate is refused with an error naming the server and tool, never put in
//! place of the first, and the entry that listed it keeps its other tools. Every tool's effects are `exec` and
//! `network`, whatever its annotations hint, its exposure is `codemode` unless its entry says `codemode: false`
//! (then `deferred`), and it can move to the background. Its description and title are the server's, cut short,
//! less the invisible and bidirectional characters [`crate::pin::strip_hidden`] takes out; so are the `description`
//! and `title` strings, property names and literal data inside its schemas. A tool with any stripped
//! adds one [`Warning`]; its annotations are hints that change nothing. Its pin is of the tool as listed, before any of that.
//!
//! The caller moves a tool whose pin no longer holds, or that appeared after its server's catalog was pinned, to
//! [`Registry::quarantined`]: it is offered to no one, and [`Registry::find`] still finds it, so a call to it is
//! refused by the pin rather than told the tool doesn't exist.

use std::collections::{BTreeSet, HashSet};

use serde_json::{Value, json};

use crate::entry::Entry;
use crate::names::{quoted, registry_name, tool_problem};
use crate::pin::{
    MAX_TOOL_DESCRIPTION_CHARS, sanitize_description, sanitize_schema_descriptions,
    sanitize_visible_text,
};

/// The longest description kept, in Unicode scalar characters ([`MAX_TOOL_DESCRIPTION_CHARS`]).
pub const MAX_DESCRIPTION: usize = MAX_TOOL_DESCRIPTION_CHARS;
/// The longest title kept, in bytes.
pub const MAX_TITLE: usize = 256;
/// The effects every MCP tool has.
pub const EFFECTS: [&str; 2] = ["EFFECT_EXEC", "EFFECT_NETWORK"];

/// One registered tool.
#[derive(Clone, Debug, PartialEq)]
pub struct Tool {
    /// Its registry name, `mcp__<server>__<tool>`.
    pub name: String,
    /// Its server's name.
    pub server: String,
    /// Its name as the server gives it.
    pub tool: String,
    /// The fingerprint of the entry it runs on.
    pub fingerprint: String,
    /// Its definition, as JSON: `name`, `description`, `inputSchema`, `effects`, `exposure`, `source`, `background`,
    /// and `title` and `outputSchema` when the server gives them. The schemas are JSON text.
    pub def: Value,
    /// The pin of the schema the server listed it with ([`crate::pin::schema_hash`]).
    pub schema_hash: String,
}

/// One server's part of the registry.
pub struct Listing<'a> {
    /// The server's entry.
    pub entry: &'a Entry,
    /// Its cached tool list, as the server gave it.
    pub tools: &'a [Value],
    /// The tools this process turned off beside the entry's own `disabled_tools`.
    pub off: Option<&'a BTreeSet<String>>,
    /// Whether the session runs Code Mode: with it off, a Code Mode entry falls back to direct or deferred.
    pub codemode_enabled: bool,
}

/// What a [`Warning`] is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WarningKind {
    /// Invisible or bidirectional characters were stripped from tool `tool`'s description or title, or from a
    /// description or title inside its input schema, before the model saw them.
    HiddenCharacters {
        /// The tool, as the server names it.
        tool: String,
        /// How many characters were stripped.
        stripped: usize,
    },
    /// The server's tool list no longer matches the catalog pinned with its first list: the tools that changed or
    /// appeared since are quarantined until the server is connected again.
    CatalogDrift {
        /// The pinned catalog's SHA-256.
        pinned: String,
        /// The SHA-256 of the list now.
        now: String,
        /// The tools whose pinned fields changed, as the server names them.
        changed: Vec<String>,
        /// The tools that appeared after the pin, as the server names them.
        new: Vec<String>,
    },
}

/// A warning about one server's tools: kept on the registry and shown in the server's status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warning {
    /// The server's name.
    pub server: String,
    /// The fingerprint of the entry that listed the tools.
    pub fingerprint: String,
    /// What it is about.
    pub kind: WarningKind,
    /// The warning in words, naming the server and each tool.
    pub message: String,
}

/// The registered tools, and the errors for the ones refused.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Registry {
    /// Registered and offered, in listing order.
    pub tools: Vec<Tool>,
    /// One error per refused tool, naming its server and tool.
    pub refused: Vec<String>,
    /// Registered but offered to no one: tools whose pin no longer holds, or that appeared after their server's
    /// catalog was pinned, until the server is connected again.
    pub quarantined: Vec<Tool>,
    /// What building it, and quarantining, warned of.
    pub warnings: Vec<Warning>,
}

/// `text` cut to at most `max` bytes, on a character boundary.
pub fn cut(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_string();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_string()
}

/// The definition of `tool`, listed by `entry` and named `name` by the server, registered as `registry`; a
/// description, title or input-schema description or title with hidden/escape characters adds a warning to `warnings`.
fn def(
    entry: &Entry,
    codemode_enabled: bool,
    registry: &str,
    name: &str,
    tool: &Value,
    warnings: &mut Vec<Warning>,
) -> Value {
    let mut stripped = 0;
    let description = tool
        .get("description")
        .and_then(Value::as_str)
        .map(|text| {
            let (kept, hidden, _truncated) = sanitize_description(text, MAX_TOOL_DESCRIPTION_CHARS);
            stripped += hidden;
            kept
        })
        .unwrap_or_default();
    let title = tool
        .get("title")
        .and_then(Value::as_str)
        .map(|text| {
            let (kept, hidden) = sanitize_visible_text(text);
            stripped += hidden;
            cut(&kept, MAX_TITLE)
        })
        .unwrap_or_default();
    let mut raw_schema = tool
        .get("inputSchema")
        .filter(|schema| schema.is_object())
        .cloned()
        .unwrap_or_else(|| json!({"type": "object"}));
    stripped += sanitize_schema_descriptions(&mut raw_schema).stripped;
    let mut output = tool.get("outputSchema").filter(|s| s.is_object()).cloned();
    if let Some(schema) = &mut output {
        stripped += sanitize_schema_descriptions(schema).stripped;
    }
    if stripped > 0 {
        warnings.push(Warning {
            server: entry.name.clone(),
            fingerprint: entry.fingerprint(),
            kind: WarningKind::HiddenCharacters {
                tool: name.to_string(),
                stripped,
            },
            message: format!(
                "server {}: tool {}: {stripped} invisible or bidirectional characters were stripped from its description, title or input schema/output schema before the model saw them",
                quoted(&entry.name),
                quoted(name)
            ),
        });
    }
    let schema = crate::compact::compact_schema(raw_schema, crate::compact::MAX_SCHEMA_BYTES);
    let mut def = json!({
        "name": registry,
        "description": description,
        "inputSchema": schema.to_string(),
        "effects": EFFECTS,
        "exposure": if codemode_enabled && entry.codemode() {
            "EXPOSURE_CODEMODE"
        } else if entry.always_load() {
            "EXPOSURE_DIRECT"
        } else {
            "EXPOSURE_DEFERRED"
        },
        "source": entry.name,
        "background": { "mode": "allowed" },
    });
    if !title.is_empty() {
        def["title"] = json!(title);
    }
    if let Some(output) = output {
        let schema = crate::compact::compact_schema(output, crate::compact::MAX_SCHEMA_BYTES);
        def["outputSchema"] = json!(schema.to_string());
    }
    def
}

impl Registry {
    /// The registry `listings` make, in order: an earlier listing's tool keeps its name.
    pub fn build<'a>(listings: impl IntoIterator<Item = Listing<'a>>) -> Registry {
        let mut registry = Registry::default();
        let mut taken = HashSet::new();
        for Listing {
            entry,
            tools,
            off,
            codemode_enabled,
        } in listings
        {
            let server = quoted(&entry.name);
            for tool in tools {
                let Some(name) = tool.get("name").and_then(Value::as_str) else {
                    registry
                        .refused
                        .push(format!("server {server}: a listed tool has no name"));
                    continue;
                };
                if let Some(problem) = tool_problem(name) {
                    registry
                        .refused
                        .push(format!("server {server}: tool {}: {problem}", quoted(name)));
                    continue;
                }
                if entry
                    .config
                    .disabled_tools
                    .iter()
                    .any(|disabled| disabled == name)
                    || off.is_some_and(|off| off.contains(name))
                {
                    continue;
                }
                let full = registry_name(&entry.name, name);
                if !taken.insert(full.clone()) {
                    registry.refused.push(format!(
                        "server {server}: tool {} is refused: {full} is already registered, and a duplicate never replaces it",
                        quoted(name)
                    ));
                    continue;
                }
                registry.tools.push(Tool {
                    def: def(
                        entry,
                        codemode_enabled,
                        &full,
                        name,
                        tool,
                        &mut registry.warnings,
                    ),
                    name: full,
                    server: entry.name.clone(),
                    tool: name.to_string(),
                    fingerprint: entry.fingerprint(),
                    schema_hash: crate::pin::schema_hash(tool),
                });
            }
        }
        registry
    }

    /// The tool registered as `name`, offered or quarantined: a call to a quarantined one is refused by its pin.
    pub fn find(&self, name: &str) -> Option<&Tool> {
        self.tools
            .iter()
            .chain(&self.quarantined)
            .find(|tool| tool.name == name)
    }

    /// The offered tools of server `server`, in order.
    pub fn of_server<'a>(&'a self, server: &'a str) -> impl Iterator<Item = &'a Tool> + 'a {
        self.tools.iter().filter(move |tool| tool.server == server)
    }
}
