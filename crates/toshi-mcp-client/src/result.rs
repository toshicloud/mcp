//! A server's answer made a tool result's parts.
//!
//! Every field of the answer becomes a part, in order: each `content` item, then `structuredContent` as a `data`
//! part, then `_meta` as text. Each part's source is this crate's, `<server>/<tool>` with `untrusted: true`, and
//! nothing in the answer can set it: no source, trust flag or annotation is read from the server, so a field that
//! looks trusted still renders as untrusted content. Text is kept as the server wrote it; the renderer escapes it,
//! since it knows the tag the text goes in.

use serde_json::{Value, json};

use crate::names::quoted;

/// A normalized answer.
#[derive(Clone, Debug, PartialEq)]
pub struct Normalized {
    /// Whether the server said the call failed (`isError`).
    pub failed: bool,
    /// The parts, as JSON: each a `text`, `image` or `data` member beside its `source`.
    pub parts: Vec<Value>,
    /// `structuredContent` as JSON text, when there is one.
    pub structured: Option<String>,
}

/// The source every part from `server`'s `tool` carries.
pub fn source(server: &str, tool: &str) -> Value {
    json!({ "uri": format!("{server}/{tool}"), "untrusted": true })
}

/// `value` as JSON text with a space after each `,` and `:`, the way a person writes it.
pub fn spaced(value: &Value) -> String {
    match value {
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(spaced).collect::<Vec<_>>().join(", ")
        ),
        Value::Object(map) => {
            let fields: Vec<String> = map
                .iter()
                .map(|(key, value)| format!("{}: {}", Value::String(key.clone()), spaced(value)))
                .collect();
            format!("{{{}}}", fields.join(", "))
        }
        other => other.to_string(),
    }
}

/// Whether `data` is padded standard base64, which a bytes field reads.
pub fn is_base64(data: &str) -> bool {
    let body = data.trim_end_matches('=');
    !data.is_empty()
        && data.len().is_multiple_of(4)
        && data.len() - body.len() <= 2
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn text(text: impl Into<String>, source: &Value) -> Value {
    json!({ "text": text.into(), "source": source })
}

fn content(item: &Value, source: &Value) -> Value {
    let field = |key: &str| item.get(key).and_then(Value::as_str);
    match field("type") {
        Some("text") => text(field("text").unwrap_or_default(), source),
        Some("image") => match (field("data"), field("mimeType")) {
            (Some(data), Some(media)) if is_base64(data) && media.starts_with("image/") => {
                json!({ "image": { "mediaType": media, "data": data }, "source": source })
            }
            _ => text(
                "[an image the server sent that isn't base64 image data; not shown]",
                source,
            ),
        },
        Some("audio") => text("[an audio clip; not shown]", source),
        Some("resource") => {
            let resource = item.get("resource").unwrap_or(&Value::Null);
            match resource.get("text").and_then(Value::as_str) {
                Some(body) => text(body, source),
                None => {
                    let uri = resource
                        .get("uri")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    text(
                        format!("[a binary resource {}; not shown]", quoted(uri)),
                        source,
                    )
                }
            }
        }
        Some("resource_link") => text(
            format!(
                "a resource link: {}",
                quoted(field("uri").unwrap_or_default())
            ),
            source,
        ),
        _ => text(spaced(item), source),
    }
}

/// The parts of `result`, the answer `server` gave to a `tools/call` of `tool`.
pub fn tool_result(server: &str, tool: &str, result: &Value) -> Normalized {
    let source = source(server, tool);
    let mut parts: Vec<Value> = result
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|item| content(item, &source))
        .collect();
    let structured = result
        .get("structuredContent")
        .filter(|value| !value.is_null());
    if let Some(value) = structured {
        parts.push(match value {
            Value::Object(_) => json!({ "data": value, "source": source }),
            other => text(spaced(other), &source),
        });
    }
    if let Some(meta) = result
        .get("_meta")
        .filter(|meta| meta.as_object().is_some_and(|meta| !meta.is_empty()))
    {
        parts.push(text(spaced(meta), &source));
    }
    Normalized {
        failed: result.get("isError") == Some(&Value::Bool(true)),
        parts,
        structured: structured.map(Value::to_string),
    }
}

/// The parts of `result`, the answer `server` gave to a `resources/read`, sourced as `<server>/<tool>`.
pub fn resource_result(server: &str, tool: &str, result: &Value) -> Normalized {
    let source = source(server, tool);
    let parts = result
        .get("contents")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|item| match item.get("text").and_then(Value::as_str) {
            Some(body) => text(body, &source),
            None => {
                let uri = item.get("uri").and_then(Value::as_str).unwrap_or_default();
                text(
                    format!("[a binary resource {}; not shown]", quoted(uri)),
                    &source,
                )
            }
        })
        .collect();
    Normalized {
        failed: false,
        parts,
        structured: None,
    }
}
