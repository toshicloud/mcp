//! Request, flat form schema, URL, and response-content validation for MCP elicitation (`SEP-2322`).

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use serde_json::{Map, Value};
use toshi_egress_policy::{canonical_public_host, is_strict_public_https_url};
use toshi_text_sanitize::{
    is_invisible_format_char, sanitize_collapsed_line, sanitize_single_line, sanitize_text,
};

use super::{
    ElicitationRequest, EnumOption, FieldKind, FieldSpec, FormSchema, InvalidParams,
    MAX_DESCRIPTION_CHARS, MAX_ENUM_OPTIONS, MAX_FORM_FIELDS, MAX_LABEL_CHARS, MAX_MESSAGE_CHARS,
    MAX_SCHEMA_BYTES, MAX_STRING_VALUE_CHARS, MAX_URL_BYTES,
};

const ALLOWED_FORMATS: [&str; 4] = ["email", "uri", "date", "date-time"];
const DISALLOWED_SCHEMA_KEYS: [&str; 10] = [
    "$ref",
    "$defs",
    "definitions",
    "oneOf",
    "anyOf",
    "allOf",
    "not",
    "patternProperties",
    "items",
    "prefixItems",
];

/// Validate and parse raw JSON-RPC `params` for `elicitation/create`.
pub fn parse_request(params: &Value) -> Result<ElicitationRequest, InvalidParams> {
    let Some(obj) = params.as_object() else {
        return Err(InvalidParams("params must be an object".to_string()));
    };
    let raw_message = obj
        .get("message")
        .and_then(Value::as_str)
        .ok_or_else(|| InvalidParams("message must be a non-empty string".to_string()))?;
    if raw_message.chars().count() > MAX_MESSAGE_CHARS {
        return Err(InvalidParams(format!(
            "message exceeds {MAX_MESSAGE_CHARS} characters"
        )));
    }
    let message = sanitize_text(raw_message).trim().to_string();
    if message.is_empty() {
        return Err(InvalidParams("message must not be blank".to_string()));
    }
    let mode = match obj.get("mode") {
        None | Some(Value::Null) => "form",
        Some(Value::String(m)) => m.as_str(),
        Some(_) => return Err(InvalidParams("mode must be a string".to_string())),
    };
    match mode {
        "form" => {
            let raw_schema = obj.get("requestedSchema").ok_or_else(|| {
                InvalidParams("requestedSchema is required for form mode".to_string())
            })?;
            let schema = parse_form_schema(raw_schema)?;
            Ok(ElicitationRequest::Form { message, schema })
        }
        "url" => parse_url_request(obj, message),
        other => Err(InvalidParams(format!(
            "unsupported elicitation mode: {other}"
        ))),
    }
}

fn parse_url_request(
    obj: &Map<String, Value>,
    message: String,
) -> Result<ElicitationRequest, InvalidParams> {
    let elicitation_id = obj
        .get("elicitationId")
        .and_then(Value::as_str)
        .ok_or_else(|| InvalidParams("elicitationId is required for url mode".to_string()))?;
    if elicitation_id.is_empty()
        || elicitation_id.chars().count() > MAX_LABEL_CHARS
        || elicitation_id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_invisible_format_char(c))
        || sanitize_single_line(elicitation_id) != elicitation_id
    {
        return Err(InvalidParams(
            "elicitationId must be a non-empty printable token".to_string(),
        ));
    }
    let url = obj
        .get("url")
        .and_then(Value::as_str)
        .ok_or_else(|| InvalidParams("url is required for url mode".to_string()))?;
    validate_elicitation_url(url)?;
    Ok(ElicitationRequest::Url {
        message,
        elicitation_id: elicitation_id.to_string(),
        url: url.to_string(),
    })
}

/// Strictly validate an out-of-band elicitation URL: public `https://` only, no loopback/private/
/// metadata/local/intranet hosts, no userinfo/fragments/controls/invisible/non-ASCII characters.
pub fn validate_elicitation_url(url: &str) -> Result<(), InvalidParams> {
    if url.is_empty() || url.len() > MAX_URL_BYTES {
        return Err(InvalidParams(format!(
            "url must be between 1 and {MAX_URL_BYTES} bytes"
        )));
    }
    if !url.is_ascii() || url.chars().any(is_invisible_format_char) {
        return Err(InvalidParams(
            "url must contain only visible ASCII characters".to_string(),
        ));
    }
    if !is_strict_public_https_url(url) {
        return Err(InvalidParams(
            "url must be a public https:// URL without userinfo, fragments, or private/loopback targets"
                .to_string(),
        ));
    }
    // Reject single-label non-IP hostnames (e.g. `https://intranet/` or `https://metadata/`).
    let rest = url.strip_prefix("https://").unwrap_or_default();
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    if !authority.starts_with('[') {
        let host_part = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
        let host = host_part.strip_suffix('.').unwrap_or(host_part);
        if host.parse::<IpAddr>().is_err() && canonical_public_host(host).is_none() {
            return Err(InvalidParams(
                "url host must be a valid public domain or public IP address".to_string(),
            ));
        }
    }
    Ok(())
}

fn parse_form_schema(raw: &Value) -> Result<FormSchema, InvalidParams> {
    if raw.to_string().len() > MAX_SCHEMA_BYTES {
        return Err(InvalidParams(format!(
            "requestedSchema exceeds {MAX_SCHEMA_BYTES} bytes"
        )));
    }
    let Some(obj) = raw.as_object() else {
        return Err(InvalidParams(
            "requestedSchema must be an object".to_string(),
        ));
    };
    if obj.get("type").and_then(Value::as_str) != Some("object") {
        return Err(InvalidParams(
            "requestedSchema.type must be \"object\"".to_string(),
        ));
    }
    for banned in DISALLOWED_SCHEMA_KEYS {
        if obj.contains_key(banned) {
            return Err(InvalidParams(format!(
                "requestedSchema contains unsupported keyword {banned}"
            )));
        }
    }
    if let Some(additional) = obj.get("additionalProperties")
        && !matches!(additional, Value::Bool(_))
    {
        return Err(InvalidParams(
            "requestedSchema.additionalProperties must be a boolean".to_string(),
        ));
    }
    let Some(props) = obj.get("properties").and_then(Value::as_object) else {
        return Err(InvalidParams(
            "requestedSchema.properties must be an object".to_string(),
        ));
    };
    if props.is_empty() || props.len() > MAX_FORM_FIELDS {
        return Err(InvalidParams(format!(
            "requestedSchema.properties must declare 1 to {MAX_FORM_FIELDS} fields"
        )));
    }
    let mut fields = BTreeMap::new();
    for (name, prop) in props {
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            return Err(InvalidParams(format!(
                "property name {name:?} must match [A-Za-z0-9_.-]{{1,64}}"
            )));
        }
        fields.insert(name.clone(), parse_field_spec(name, prop)?);
    }
    let mut required = HashSet::new();
    if let Some(req_val) = obj.get("required") {
        let Some(arr) = req_val.as_array() else {
            return Err(InvalidParams(
                "requestedSchema.required must be an array of field names".to_string(),
            ));
        };
        if arr.len() > MAX_FORM_FIELDS {
            return Err(InvalidParams(
                "requestedSchema.required exceeds field limit".to_string(),
            ));
        }
        for item in arr {
            let Some(name) = item.as_str() else {
                return Err(InvalidParams(
                    "requestedSchema.required items must be strings".to_string(),
                ));
            };
            if !fields.contains_key(name) {
                return Err(InvalidParams(format!(
                    "required field {name:?} is not declared in properties"
                )));
            }
            if !required.insert(name.to_string()) {
                return Err(InvalidParams(format!("duplicate required field {name:?}")));
            }
        }
    }
    Ok(FormSchema { fields, required })
}

fn parse_field_spec(name: &str, raw: &Value) -> Result<FieldSpec, InvalidParams> {
    let Some(obj) = raw.as_object() else {
        return Err(InvalidParams(format!(
            "property {name:?} schema must be an object"
        )));
    };
    for banned in DISALLOWED_SCHEMA_KEYS
        .iter()
        .chain(&["properties", "additionalProperties"])
    {
        if obj.contains_key(*banned) {
            return Err(InvalidParams(format!(
                "property {name:?} contains unsupported nested/combinator keyword {banned}"
            )));
        }
    }
    let title = parse_opt_sanitized(obj, "title", MAX_LABEL_CHARS)?;
    let description = parse_opt_sanitized(obj, "description", MAX_DESCRIPTION_CHARS)?;
    let kind_str = obj.get("type").and_then(Value::as_str).ok_or_else(|| {
        InvalidParams(format!(
            "property {name:?} must have a primitive string type"
        ))
    })?;
    let kind = match kind_str {
        "string" => parse_string_field(name, obj)?,
        "number" => parse_number_field(name, obj)?,
        "integer" => parse_integer_field(name, obj)?,
        "boolean" => parse_boolean_field(name, obj)?,
        other => {
            return Err(InvalidParams(format!(
                "property {name:?} has unsupported type {other:?}; only string, number, integer, boolean are allowed"
            )));
        }
    };
    Ok(FieldSpec {
        title,
        description,
        kind,
    })
}

fn parse_opt_sanitized(
    obj: &Map<String, Value>,
    key: &str,
    max_chars: usize,
) -> Result<Option<String>, InvalidParams> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let cleaned = sanitize_collapsed_line(s, max_chars);
            Ok((!cleaned.is_empty()).then_some(cleaned))
        }
        Some(_) => Err(InvalidParams(format!("{key} must be a string"))),
    }
}

fn parse_string_field(name: &str, obj: &Map<String, Value>) -> Result<FieldKind, InvalidParams> {
    let min_length = parse_opt_usize(obj, "minLength", name)?;
    let max_length = parse_opt_usize(obj, "maxLength", name)?;
    if let (Some(min), Some(max)) = (min_length, max_length)
        && min > max
    {
        return Err(InvalidParams(format!(
            "property {name:?}: minLength exceeds maxLength"
        )));
    }
    let format = match obj.get("format") {
        None | Some(Value::Null) => None,
        Some(Value::String(f)) if ALLOWED_FORMATS.contains(&f.as_str()) => Some(f.clone()),
        Some(_) => {
            return Err(InvalidParams(format!(
                "property {name:?}: unsupported string format"
            )));
        }
    };
    let enum_options = parse_enum_options(name, obj)?;
    let clamped_max = max_length.map(|m| m.min(MAX_STRING_VALUE_CHARS));
    let default = match obj.get("default") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let clean = sanitize_single_line(s);
            let kind = FieldKind::String {
                min_length,
                max_length: clamped_max,
                format: format.clone(),
                enum_options: enum_options.clone(),
                default: None,
            };
            validate_field_value(name, &kind, &Value::String(clean.clone()))
                .map_err(InvalidParams)?;
            Some(clean)
        }
        Some(_) => {
            return Err(InvalidParams(format!(
                "property {name:?}: default must be a string"
            )));
        }
    };
    Ok(FieldKind::String {
        min_length,
        max_length: clamped_max,
        format,
        enum_options,
        default,
    })
}

fn parse_enum_options(
    name: &str,
    obj: &Map<String, Value>,
) -> Result<Option<Vec<EnumOption>>, InvalidParams> {
    let Some(raw_enum) = obj.get("enum") else {
        return Ok(None);
    };
    let Some(arr) = raw_enum.as_array() else {
        return Err(InvalidParams(format!(
            "property {name:?}: enum must be an array"
        )));
    };
    if arr.is_empty() || arr.len() > MAX_ENUM_OPTIONS {
        return Err(InvalidParams(format!(
            "property {name:?}: enum must have 1 to {MAX_ENUM_OPTIONS} options"
        )));
    }
    let enum_names = match obj.get("enumNames") {
        None | Some(Value::Null) => None,
        Some(Value::Array(names)) if names.len() == arr.len() => Some(names),
        Some(_) => {
            return Err(InvalidParams(format!(
                "property {name:?}: enumNames must be an array matching enum length"
            )));
        }
    };
    let mut seen = HashSet::new();
    let mut options = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let Some(raw_val) = item.as_str() else {
            return Err(InvalidParams(format!(
                "property {name:?}: enum values must be strings"
            )));
        };
        let val = sanitize_single_line(raw_val);
        if val.trim().is_empty()
            || val.chars().count() > MAX_LABEL_CHARS
            || !seen.insert(val.clone())
        {
            return Err(InvalidParams(format!(
                "property {name:?}: enum values must be non-empty unique strings of at most {MAX_LABEL_CHARS} chars"
            )));
        }
        let raw_label = enum_names
            .and_then(|names| names.get(i))
            .and_then(Value::as_str)
            .unwrap_or(&val);
        let label = sanitize_collapsed_line(raw_label, MAX_LABEL_CHARS);
        let label = if label.is_empty() { val.clone() } else { label };
        options.push(EnumOption { value: val, label });
    }
    Ok(Some(options))
}

fn parse_number_field(name: &str, obj: &Map<String, Value>) -> Result<FieldKind, InvalidParams> {
    let minimum = parse_opt_f64(obj, "minimum", name)?;
    let maximum = parse_opt_f64(obj, "maximum", name)?;
    if let (Some(min), Some(max)) = (minimum, maximum)
        && min > max
    {
        return Err(InvalidParams(format!(
            "property {name:?}: minimum exceeds maximum"
        )));
    }
    let default = parse_opt_f64(obj, "default", name)?;
    if let Some(d) = default
        && (minimum.is_some_and(|min| d < min) || maximum.is_some_and(|max| d > max))
    {
        return Err(InvalidParams(format!(
            "property {name:?}: default is outside [minimum, maximum]"
        )));
    }
    Ok(FieldKind::Number {
        minimum,
        maximum,
        default,
    })
}

fn parse_integer_field(name: &str, obj: &Map<String, Value>) -> Result<FieldKind, InvalidParams> {
    let minimum = parse_opt_i64(obj, "minimum", name)?;
    let maximum = parse_opt_i64(obj, "maximum", name)?;
    if let (Some(min), Some(max)) = (minimum, maximum)
        && min > max
    {
        return Err(InvalidParams(format!(
            "property {name:?}: minimum exceeds maximum"
        )));
    }
    let default = parse_opt_i64(obj, "default", name)?;
    if let Some(d) = default
        && (minimum.is_some_and(|min| d < min) || maximum.is_some_and(|max| d > max))
    {
        return Err(InvalidParams(format!(
            "property {name:?}: default is outside [minimum, maximum]"
        )));
    }
    Ok(FieldKind::Integer {
        minimum,
        maximum,
        default,
    })
}

fn parse_boolean_field(name: &str, obj: &Map<String, Value>) -> Result<FieldKind, InvalidParams> {
    let default = match obj.get("default") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return Err(InvalidParams(format!(
                "property {name:?}: default must be a boolean"
            )));
        }
    };
    Ok(FieldKind::Boolean { default })
}

fn parse_opt_usize(
    obj: &Map<String, Value>,
    key: &str,
    field: &str,
) -> Result<Option<usize>, InvalidParams> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .map(Some)
            .ok_or_else(|| {
                InvalidParams(format!(
                    "property {field:?}: {key} must be a non-negative integer"
                ))
            }),
        Some(_) => Err(InvalidParams(format!(
            "property {field:?}: {key} must be a non-negative integer"
        ))),
    }
}

fn parse_opt_f64(
    obj: &Map<String, Value>,
    key: &str,
    field: &str,
) -> Result<Option<f64>, InvalidParams> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|v| v.is_finite())
            .map(Some)
            .ok_or_else(|| {
                InvalidParams(format!("property {field:?}: {key} must be a finite number"))
            }),
        Some(_) => Err(InvalidParams(format!(
            "property {field:?}: {key} must be a finite number"
        ))),
    }
}

fn parse_opt_i64(
    obj: &Map<String, Value>,
    key: &str,
    field: &str,
) -> Result<Option<i64>, InvalidParams> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(Some)
            .ok_or_else(|| InvalidParams(format!("property {field:?}: {key} must be an integer"))),
        Some(_) => Err(InvalidParams(format!(
            "property {field:?}: {key} must be an integer"
        ))),
    }
}

/// Validate a user-supplied JSON object against `schema` before returning `{ "action": "accept", "content": ... }`.
pub fn validate_form_content(
    schema: &FormSchema,
    raw: &Value,
) -> Result<Map<String, Value>, String> {
    let Some(obj) = raw.as_object() else {
        return Err("response must be a JSON object".to_string());
    };
    for req in &schema.required {
        if !obj.contains_key(req) {
            return Err(format!("missing required field {req:?}"));
        }
    }
    let mut validated = Map::new();
    for (key, val) in obj {
        let Some(spec) = schema.fields.get(key) else {
            return Err(format!("unexpected field {key:?}"));
        };
        let checked = validate_field_value(key, &spec.kind, val)?;
        validated.insert(key.clone(), checked);
    }
    Ok(validated)
}

fn validate_field_value(name: &str, kind: &FieldKind, value: &Value) -> Result<Value, String> {
    match kind {
        FieldKind::String {
            min_length,
            max_length,
            format,
            enum_options,
            ..
        } => {
            let Some(s) = value.as_str() else {
                return Err(format!("field {name:?} must be a string"));
            };
            let len = s.chars().count();
            if len > MAX_STRING_VALUE_CHARS {
                return Err(format!("field {name:?} exceeds max string length"));
            }
            if let Some(min) = min_length
                && len < *min
            {
                return Err(format!("field {name:?} shorter than minLength {min}"));
            }
            if let Some(max) = max_length
                && len > *max
            {
                return Err(format!("field {name:?} longer than maxLength {max}"));
            }
            if let Some(opts) = enum_options
                && !opts.iter().any(|opt| opt.value == s)
            {
                return Err(format!(
                    "field {name:?} value is not an allowed enum option"
                ));
            }
            if let Some(fmt) = format
                && !matches_format(fmt, s)
            {
                return Err(format!("field {name:?} does not match format {fmt:?}"));
            }
            Ok(Value::String(s.to_string()))
        }
        FieldKind::Number {
            minimum, maximum, ..
        } => {
            let Some(n) = value.as_f64().filter(|v| v.is_finite()) else {
                return Err(format!("field {name:?} must be a finite number"));
            };
            if let Some(min) = minimum
                && n < *min
            {
                return Err(format!("field {name:?} is below minimum {min}"));
            }
            if let Some(max) = maximum
                && n > *max
            {
                return Err(format!("field {name:?} is above maximum {max}"));
            }
            Ok(value.clone())
        }
        FieldKind::Integer {
            minimum, maximum, ..
        } => {
            let Some(n) = value.as_i64() else {
                return Err(format!("field {name:?} must be an integer"));
            };
            if let Some(min) = minimum
                && n < *min
            {
                return Err(format!("field {name:?} is below minimum {min}"));
            }
            if let Some(max) = maximum
                && n > *max
            {
                return Err(format!("field {name:?} is above maximum {max}"));
            }
            Ok(Value::Number(n.into()))
        }
        FieldKind::Boolean { .. } => {
            let Some(b) = value.as_bool() else {
                return Err(format!("field {name:?} must be a boolean"));
            };
            Ok(Value::Bool(b))
        }
    }
}

fn matches_format(format: &str, value: &str) -> bool {
    if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    match format {
        "email" => value.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        }),
        "uri" => value.split_once(':').is_some_and(|(scheme, rest)| {
            !scheme.is_empty()
                && scheme.as_bytes()[0].is_ascii_alphabetic()
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
                && !rest.is_empty()
        }),
        "date" => is_iso_date(value),
        "date-time" => {
            let Some((date, time_tz)) = value.split_once(['T', 't']) else {
                return false;
            };
            is_iso_date(date) && time_tz.len() >= 9 && is_iso_time_with_tz(time_tz)
        }
        _ => false,
    }
}

fn is_iso_date(s: &str) -> bool {
    if !s.is_ascii() {
        return false;
    }
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let year_ok = b[0..4].iter().all(u8::is_ascii_digit);
    let month: u8 = s[5..7].parse().unwrap_or(0);
    let day: u8 = s[8..10].parse().unwrap_or(0);
    year_ok && (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn is_iso_time_with_tz(s: &str) -> bool {
    if !s.is_ascii() {
        return false;
    }
    let b = s.as_bytes();
    if b.len() < 9 || b[2] != b':' || b[5] != b':' {
        return false;
    }
    let hour: u8 = s[0..2].parse().unwrap_or(99);
    let min: u8 = s[3..5].parse().unwrap_or(99);
    let sec: u8 = s[6..8].parse().unwrap_or(99);
    if hour > 23 || min > 59 || sec > 60 {
        return false;
    }
    let rest = &s[8..];
    let tz = if let Some(frac) = rest.strip_prefix('.') {
        let digits = frac.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return false;
        }
        &frac[digits..]
    } else {
        rest
    };
    tz == "Z"
        || tz == "z"
        || (tz.len() == 6
            && matches!(tz.as_bytes()[0], b'+' | b'-')
            && tz.as_bytes()[3] == b':'
            && tz[1..3].parse::<u8>().is_ok_and(|h| h <= 23)
            && tz[4..6].parse::<u8>().is_ok_and(|m| m <= 59))
}
