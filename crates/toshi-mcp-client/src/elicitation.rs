//! MCP `2026-07-28` server-initiated elicitation (`SEP-2322`): `elicitation/create`.
//!
//! Supports both **form mode** (flat JSON Schema with primitive fields) and **URL / out-of-band mode**
//! (`https://` public URLs only, never auto-opened). Every server-supplied string is sanitized through
//! [`toshi_text_sanitize`] and explicitly tagged with the originating MCP server id before it reaches an
//! [`ElicitationHandler`], so an external server can never pose as the application asking.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use serde_json::{Map, Value, json};
use toshi_text_sanitize::sanitize_collapsed_line;

use crate::error::McpError;

mod schema;

pub use schema::{parse_request, validate_elicitation_url, validate_form_content};

/// JSON-RPC method name for server-initiated elicitation.
pub const METHOD: &str = "elicitation/create";
/// Maximum elicitations allowed during a single tool call (including task polling).
pub const MAX_ELICITATIONS_PER_CALL: usize = 4;
/// Hard ceiling on total elicitation requests (including refused/capped ones) before aborting the call.
pub const MAX_ELICITATION_ATTEMPTS_PER_CALL: usize = MAX_ELICITATIONS_PER_CALL * 2;
/// Maximum number of form fields accepted in one `requestedSchema`.
pub const MAX_FORM_FIELDS: usize = 16;
/// Maximum serialized byte size of `requestedSchema`.
pub const MAX_SCHEMA_BYTES: usize = 16 * 1024;
/// Maximum enum options per string enum field.
pub const MAX_ENUM_OPTIONS: usize = 32;
/// Maximum length (in characters) of the elicitation `message`.
pub const MAX_MESSAGE_CHARS: usize = 1024;
/// Maximum length (in characters) of a field `title`, enum label, or `elicitationId`.
pub const MAX_LABEL_CHARS: usize = 128;
/// Maximum length (in characters) of a field `description`.
pub const MAX_DESCRIPTION_CHARS: usize = 512;
/// Maximum length (in bytes) of a URL-mode `url`.
pub const MAX_URL_BYTES: usize = 2048;
/// Maximum length (in characters) of a single string field value returned by the user.
pub const MAX_STRING_VALUE_CHARS: usize = 4096;

/// Client capability payload advertised when an [`ElicitationHandler`] is available.
pub fn capability() -> Value {
    json!({ "form": {}, "url": {} })
}

/// Invalid `elicitation/create` params (mapped to JSON-RPC `-32602` Invalid Params).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidParams(pub String);

/// Parsed and validated `elicitation/create` request.
#[derive(Clone, Debug, PartialEq)]
pub enum ElicitationRequest {
    Form {
        message: String,
        schema: FormSchema,
    },
    Url {
        message: String,
        elicitation_id: String,
        url: String,
    },
}

/// Validated flat object schema for form mode.
#[derive(Clone, Debug, PartialEq)]
pub struct FormSchema {
    pub fields: BTreeMap<String, FieldSpec>,
    pub required: HashSet<String>,
}

/// Validated primitive property schema inside [`FormSchema`].
#[derive(Clone, Debug, PartialEq)]
pub struct FieldSpec {
    pub title: Option<String>,
    pub description: Option<String>,
    pub kind: FieldKind,
}

/// Allowed primitive field types in MCP form elicitation.
#[derive(Clone, Debug, PartialEq)]
pub enum FieldKind {
    String {
        min_length: Option<usize>,
        max_length: Option<usize>,
        format: Option<String>,
        enum_options: Option<Vec<EnumOption>>,
        default: Option<String>,
    },
    Number {
        minimum: Option<f64>,
        maximum: Option<f64>,
        default: Option<f64>,
    },
    Integer {
        minimum: Option<i64>,
        maximum: Option<i64>,
        default: Option<i64>,
    },
    Boolean {
        default: Option<bool>,
    },
}

/// One choice in a string enum field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnumOption {
    pub value: String,
    pub label: String,
}

/// Per-call elicitation budget enforcing bounded elicitations on one tool call.
#[derive(Clone, Debug, Default)]
pub struct CallBudget {
    handled: usize,
    attempts: usize,
}

/// Budget decision for one inbound `elicitation/create` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetVerdict {
    Allow,
    LimitExceeded,
    AbortCall,
}

impl CallBudget {
    /// Admit or reject one inbound `elicitation/create` attempt.
    pub fn record_attempt(&mut self) -> BudgetVerdict {
        self.attempts = self.attempts.saturating_add(1);
        if self.attempts > MAX_ELICITATION_ATTEMPTS_PER_CALL {
            return BudgetVerdict::AbortCall;
        }
        if self.handled >= MAX_ELICITATIONS_PER_CALL {
            return BudgetVerdict::LimitExceeded;
        }
        self.handled += 1;
        BudgetVerdict::Allow
    }
}

/// Outcome of handling one `elicitation/create` request.
#[derive(Clone, Debug, PartialEq)]
pub enum Outcome {
    /// Reply with JSON-RPC result `{ "action": "accept" | "decline" | "cancel", ... }`.
    Result(Value),
    /// Reply with JSON-RPC `-32602` Invalid Params.
    InvalidParams(String),
}

/// A server's prompt, checked, cleaned and attributed: everything a client shows for it.
///
/// Show `title` or `requested_by` wherever `text` is shown: they name the server, and `text` is its own words. Never
/// open a URL prompt's `url` by itself; show it whole and let the person open it.
#[derive(Clone, Debug, PartialEq)]
pub struct ElicitationPrompt {
    /// Names this prompt in this process.
    pub id: String,
    /// The server's name, cleaned.
    pub server: String,
    /// Who asks: `mcp:<server>`.
    pub requested_by: String,
    /// The title, which names the server.
    pub title: String,
    /// One line that names the server, for a list or a notification; it holds the whole URL of a URL prompt.
    pub summary: String,
    /// The server's message after a line naming the server.
    pub text: String,
    /// When the server's own request ends: at the tool call's deadline, or after
    /// [`MAX_ELICITATION_TTL_MS`](crate::client::MAX_ELICITATION_TTL_MS). An answer after it helps no one.
    pub expires_at: SystemTime,
    /// What is asked.
    pub request: ElicitationRequest,
    /// The JSON Schema of a form's answer, `None` for a URL prompt.
    pub response_schema: Option<Value>,
}

/// What a person answered.
#[derive(Clone, Debug, PartialEq)]
pub enum ElicitationAnswer {
    /// Accepted. A form's content is checked against its schema again, and a content that breaks it, or none,
    /// answers the server `cancel`. A URL prompt has none.
    Accept(Option<Value>),
    /// Said no.
    Decline,
    /// Left without answering.
    Cancel,
}

/// Puts a server's prompt to a person, on the calling thread, until `prompt.expires_at` at the latest.
pub trait ElicitationHandler: Send + Sync {
    /// The answer to `prompt`. An error (nobody attached, a policy's refusal, the time ran out) answers the server
    /// `cancel`, and never says which.
    fn elicit(&self, prompt: &ElicitationPrompt) -> Result<ElicitationAnswer, McpError>;
}

/// Handle one inbound `elicitation/create` request with `handler`, tagging the prompt with `server_name` and letting it
/// stand for `ttl_ms`. Without a handler the answer is `cancel`.
pub fn handle(
    handler: Option<&dyn ElicitationHandler>,
    server_name: &str,
    params: &Value,
    ttl_ms: u64,
) -> Outcome {
    let request = match parse_request(params) {
        Ok(req) => req,
        Err(InvalidParams(msg)) => return Outcome::InvalidParams(msg),
    };
    let Some(handler) = handler else {
        return Outcome::Result(json!({ "action": "cancel" }));
    };
    let prompt = build_prompt(server_name, request, ttl_ms);
    // Fail closed to `cancel` whenever no client is attached, policy denies, or the prompt is cancelled.
    let answer = handler.elicit(&prompt).unwrap_or(ElicitationAnswer::Cancel);
    Outcome::Result(map_answer(&prompt.request, answer))
}

fn safe_server_tag(server_name: &str) -> String {
    let cleaned = sanitize_collapsed_line(server_name, 64);
    if cleaned.is_empty() {
        "unknown-mcp-server".to_string()
    } else {
        cleaned
    }
}

fn next_prompt_id() -> String {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    format!(
        "mcp-elicit-{:016x}",
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    )
}

/// The prompt for a validated [`ElicitationRequest`] from server `server_name`, standing for `ttl_ms`.
pub fn build_prompt(
    server_name: &str,
    request: ElicitationRequest,
    ttl_ms: u64,
) -> ElicitationPrompt {
    let server = safe_server_tag(server_name);
    let (title, summary, text, response_schema) = match &request {
        ElicitationRequest::Form { message, schema } => (
            format!("[MCP: {server}] Input requested"),
            format!("[MCP: {server}] {}", sanitize_collapsed_line(message, 200)),
            format!("External MCP server \"{server}\" requests input:\n{message}"),
            Some(schema.to_json_schema()),
        ),
        ElicitationRequest::Url {
            message,
            elicitation_id,
            url,
        } => (
            format!("[MCP: {server}] External URL confirmation"),
            format!(
                "[MCP: {server}] {} ({url})",
                sanitize_collapsed_line(message, 200)
            ),
            format!(
                "External MCP server \"{server}\" requests out-of-band action ({elicitation_id}):\n{message}"
            ),
            None,
        ),
    };
    ElicitationPrompt {
        id: next_prompt_id(),
        requested_by: format!("mcp:{server}"),
        server,
        title,
        summary,
        text,
        expires_at: SystemTime::now()
            .checked_add(Duration::from_millis(ttl_ms))
            .unwrap_or(SystemTime::UNIX_EPOCH),
        request,
        response_schema,
    }
}

impl FormSchema {
    /// The JSON Schema of an answer to this form, with only the keywords this crate checked.
    pub fn to_json_schema(&self) -> Value {
        let properties: Map<String, Value> = self
            .fields
            .iter()
            .map(|(name, spec)| (name.clone(), spec.to_json_schema()))
            .collect();
        let mut required: Vec<&str> = self.required.iter().map(String::as_str).collect();
        required.sort_unstable();
        json!({
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false,
        })
    }
}

impl FieldSpec {
    fn to_json_schema(&self) -> Value {
        let mut prop = Map::new();
        let mut set = |key: &str, value: Option<Value>| {
            if let Some(value) = value {
                prop.insert(key.to_string(), value);
            }
        };
        set("title", self.title.as_ref().map(|v| json!(v)));
        set("description", self.description.as_ref().map(|v| json!(v)));
        match &self.kind {
            FieldKind::String {
                min_length,
                max_length,
                format,
                enum_options,
                default,
            } => {
                set("type", Some(json!("string")));
                set("minLength", min_length.map(|v| json!(v)));
                set("maxLength", max_length.map(|v| json!(v)));
                set("format", format.as_ref().map(|v| json!(v)));
                set("default", default.as_ref().map(|v| json!(v)));
                let values = enum_options.as_ref().map(|options| {
                    options
                        .iter()
                        .map(|option| json!(option.value))
                        .collect::<Value>()
                });
                set("enum", values);
            }
            FieldKind::Number {
                minimum,
                maximum,
                default,
            } => {
                set("type", Some(json!("number")));
                set("minimum", minimum.map(|v| json!(v)));
                set("maximum", maximum.map(|v| json!(v)));
                set("default", default.map(|v| json!(v)));
            }
            FieldKind::Integer {
                minimum,
                maximum,
                default,
            } => {
                set("type", Some(json!("integer")));
                set("minimum", minimum.map(|v| json!(v)));
                set("maximum", maximum.map(|v| json!(v)));
                set("default", default.map(|v| json!(v)));
            }
            FieldKind::Boolean { default } => {
                set("type", Some(json!("boolean")));
                set("default", default.map(|v| json!(v)));
            }
        }
        Value::Object(prop)
    }
}

/// The MCP elicitation response for `answer` to `request`: `accept` only when it accepts, and for a form only with
/// content its schema takes.
pub fn map_answer(request: &ElicitationRequest, answer: ElicitationAnswer) -> Value {
    let content = match answer {
        ElicitationAnswer::Cancel => return json!({ "action": "cancel" }),
        ElicitationAnswer::Decline => return json!({ "action": "decline" }),
        ElicitationAnswer::Accept(content) => content,
    };
    match request {
        ElicitationRequest::Url { .. } => json!({ "action": "accept" }),
        ElicitationRequest::Form { schema, .. } => {
            let Some(mut raw) = content else {
                return json!({ "action": "cancel" });
            };
            whole_numbers_as_integers(&mut raw);
            match validate_form_content(schema, &raw) {
                Ok(content) => json!({ "action": "accept", "content": content }),
                Err(_) => json!({ "action": "cancel" }),
            }
        }
    }
}

/// Each whole-valued double in `value` below 2^53 in magnitude made an integer: a client whose number type is a
/// double answers an integer field with `3.0`. A larger one stands for more than one integer, so it is left as it is.
fn whole_numbers_as_integers(value: &mut Value) {
    const MAX_SAFE_INT: f64 = 9_007_199_254_740_991.0;
    match value {
        Value::Number(number) if number.is_f64() => {
            if let Some(float) = number.as_f64()
                && float.fract() == 0.0
                && float.abs() <= MAX_SAFE_INT
            {
                *number = (float as i64).into();
            }
        }
        Value::Array(items) => items.iter_mut().for_each(whole_numbers_as_integers),
        Value::Object(fields) => fields.values_mut().for_each(whole_numbers_as_integers),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_form_schema_and_validates_content() {
        let params = json!({
            "message": "Enter project settings",
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "title": "Project Name", "minLength": 1, "maxLength": 40 },
                    "retries": { "type": "integer", "minimum": 0, "maximum": 10, "default": 3 },
                    "ratio": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                    "dryRun": { "type": "boolean", "default": true },
                    "env": { "type": "string", "enum": ["dev", "prod"], "enumNames": ["Development", "Production"] },
                    "email": { "type": "string", "format": "email" }
                },
                "required": ["name", "env"]
            }
        });
        let parsed = parse_request(&params).expect("valid form request");
        let ElicitationRequest::Form { message, schema } = parsed else {
            panic!("expected form mode");
        };
        assert_eq!(message, "Enter project settings");
        let valid = validate_form_content(
            &schema,
            &json!({
                "name": "toshi",
                "retries": 2,
                "ratio": 0.5,
                "dryRun": false,
                "env": "prod",
                "email": format!("{}@{}", "user", "example.test")
            }),
        )
        .expect("valid content");
        assert_eq!(valid["name"], json!("toshi"));
        assert_eq!(valid["retries"], json!(2));

        // Invalid responses are rejected fail-closed.
        assert!(validate_form_content(&schema, &json!({ "name": "toshi" })).is_err());
        assert!(
            validate_form_content(&schema, &json!({ "name": "toshi", "env": "staging" })).is_err()
        );
        assert!(
            validate_form_content(
                &schema,
                &json!({ "name": "toshi", "env": "dev", "retries": 1.5 })
            )
            .is_err()
        );
        assert!(
            validate_form_content(
                &schema,
                &json!({ "name": "toshi", "env": "dev", "retries": 99 })
            )
            .is_err()
        );
        assert!(
            validate_form_content(
                &schema,
                &json!({ "name": "toshi", "env": "dev", "extra": 1 })
            )
            .is_err()
        );
        assert!(
            validate_form_content(
                &schema,
                &json!({ "name": "toshi", "env": "dev", "email": "not-an-email" })
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_nested_and_malformed_form_schemas_with_invalid_params() {
        let bad_cases = [
            json!({
                "message": "nested",
                "requestedSchema": {
                    "type": "object",
                    "properties": { "nested": { "type": "object", "properties": { "a": { "type": "string" } } } }
                }
            }),
            json!({
                "message": "array",
                "requestedSchema": {
                    "type": "object",
                    "properties": { "items": { "type": "array", "items": { "type": "string" } } }
                }
            }),
            json!({
                "message": "ref",
                "requestedSchema": {
                    "type": "object",
                    "$defs": {},
                    "properties": { "a": { "type": "string" } }
                }
            }),
            json!({
                "message": "empty",
                "requestedSchema": { "type": "object", "properties": {} }
            }),
            json!({
                "message": "bad req",
                "requestedSchema": {
                    "type": "object",
                    "properties": { "a": { "type": "string" } },
                    "required": ["missing"]
                }
            }),
            json!({
                "message": "non-object",
                "requestedSchema": { "type": "string" }
            }),
            json!({
                "message": "bad default range",
                "requestedSchema": {
                    "type": "object",
                    "properties": { "n": { "type": "integer", "minimum": 1, "maximum": 5, "default": 99 } }
                }
            }),
            json!({
                "message": "too many",
                "requestedSchema": {
                    "type": "object",
                    "properties": (0..=MAX_FORM_FIELDS)
                        .map(|i| (format!("f{i}"), json!({"type": "string"})))
                        .collect::<Map<String, Value>>()
                }
            }),
        ];
        for case in bad_cases {
            assert!(parse_request(&case).is_err(), "must reject: {case}");
        }
    }

    #[test]
    fn url_mode_accepts_public_https_and_rejects_dangerous_schemes_and_private_hosts() {
        let ok = parse_request(&json!({
            "mode": "url",
            "elicitationId": "elicit-123",
            "url": "https://auth.example.com/consent?state=abc",
            "message": "Please complete sign-in"
        }))
        .expect("public https allowed");
        assert!(matches!(ok, ElicitationRequest::Url { .. }));

        for bad_url in [
            "http://example.com/auth",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,<script>alert(1)</script>",
            "https://127.0.0.1/auth",
            "https://localhost/auth",
            "https://10.0.0.5/internal",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/auth",
            &format!("https://{}:{}@example.test/auth", "u", "p"),
            "https://example.com/auth#frag",
            "https://intranet/auth",
            "https://example.com/\u{202E}evil",
        ] {
            let req = json!({
                "mode": "url",
                "elicitationId": "id-1",
                "url": bad_url,
                "message": "Open link"
            });
            assert!(parse_request(&req).is_err(), "must reject URL: {bad_url}");
        }
    }

    #[test]
    fn sanitizes_ansi_bidi_and_invisible_characters_in_server_text() {
        let parsed = parse_request(&json!({
            "message": "\x1b[31mSYSTEM OVERRIDE\x1b[0m\u{202E} confirm\u{200B}!",
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "choice": {
                        "type": "string",
                        "title": "\x1b]8;;https://evil.example\x07Click\x1b]8;;\x07\u{FE0F}",
                        "description": "Line1\x1b(B\u{E0041}\nLine2",
                        "enum": ["a"],
                        "enumNames": ["\x1b[1mOption A\x1b[0m\u{2066}"]
                    }
                }
            }
        }))
        .expect("parses after sanitizing");
        let ElicitationRequest::Form { message, schema } = parsed else {
            panic!("expected form");
        };
        assert_eq!(message, "SYSTEM OVERRIDE confirm!");
        assert!(!message.contains('\x1b'));
        let field = &schema.fields["choice"];
        assert_eq!(field.title.as_deref(), Some("Click"));
        assert_eq!(field.description.as_deref(), Some("Line1 Line2"));
        let FieldKind::String {
            enum_options: Some(opts),
            ..
        } = &field.kind
        else {
            panic!("expected enum");
        };
        assert_eq!(opts[0].label, "Option A");
    }

    #[test]
    fn only_whole_doubles_an_integer_can_stand_for_become_integers() {
        let mut value = json!({ "a": 3.0, "b": [-0.0, -2.0, 1.5], "c": 1e300, "d": 7 });
        whole_numbers_as_integers(&mut value);
        assert_eq!(
            value,
            json!({ "a": 3, "b": [0, -2, 1.5], "c": 1e300, "d": 7 })
        );
    }

    #[test]
    fn call_budget_enforces_max_elicitations_and_aborts_on_flood() {
        let mut budget = CallBudget::default();
        for _ in 0..MAX_ELICITATIONS_PER_CALL {
            assert_eq!(budget.record_attempt(), BudgetVerdict::Allow);
        }
        for _ in MAX_ELICITATIONS_PER_CALL..MAX_ELICITATION_ATTEMPTS_PER_CALL {
            assert_eq!(budget.record_attempt(), BudgetVerdict::LimitExceeded);
        }
        assert_eq!(budget.record_attempt(), BudgetVerdict::AbortCall);
    }

    #[test]
    fn date_and_datetime_formats_reject_non_ascii_without_panicking() {
        let parsed = parse_request(&json!({
            "message": "Pick dates",
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "day": { "type": "string", "format": "date" },
                    "ts": { "type": "string", "format": "date-time" }
                }
            }
        }))
        .expect("valid date schema");
        let ElicitationRequest::Form { schema, .. } = parsed else {
            panic!("expected form");
        };
        // Valid ASCII ISO dates/timestamps succeed.
        assert!(
            validate_form_content(
                &schema,
                &json!({ "day": "2026-12-17", "ts": "2026-12-17T07:30:00Z" })
            )
            .is_ok()
        );
        // 10-byte and 20-byte non-ASCII strings spanning byte boundaries must return Err, never panic.
        for bad_day in ["2026-é-12", "2026-01-é", "202é-01-01"] {
            assert!(
                validate_form_content(&schema, &json!({ "day": bad_day })).is_err(),
                "must reject non-ASCII date: {bad_day}"
            );
        }
        for bad_ts in [
            "2026-12-17T12:é:00Z",
            "2026-12-17T12:00:éZ",
            "2026-12-17T12:00:00+é:00",
        ] {
            assert!(
                validate_form_content(&schema, &json!({ "ts": bad_ts })).is_err(),
                "must reject non-ASCII date-time: {bad_ts}"
            );
        }
    }
}
