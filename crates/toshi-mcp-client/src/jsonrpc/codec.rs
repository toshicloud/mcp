//! JSON-RPC 2.0 constants and message builders.

use serde_json::{Value, json};

/// JSON-RPC protocol version string.
pub const VERSION: &str = "2.0";

/// The message is not JSON.
pub const PARSE_ERROR: i64 = -32700;
/// The message is JSON, but not a valid request.
pub const INVALID_REQUEST: i64 = -32600;
/// No such method.
pub const METHOD_NOT_FOUND: i64 = -32601;
/// The method refuses its params.
pub const INVALID_PARAMS: i64 = -32602;
/// The receiver failed on its own.
pub const INTERNAL_ERROR: i64 = -32603;

/// Whether `id` is a valid JSON-RPC 2.0 request id (a string or a whole integer, never `null`).
pub fn is_integer_id(id: &Value) -> bool {
    match id {
        Value::String(_) => true,
        Value::Number(number) => number.is_i64() || number.is_u64(),
        _ => false,
    }
}

/// Build a JSON-RPC 2.0 request object.
pub fn request(id: impl Into<Value>, method: &str, params: Value) -> Value {
    json!({
        "jsonrpc": VERSION,
        "id": id.into(),
        "method": method,
        "params": params,
    })
}

/// Build a JSON-RPC 2.0 success response object.
pub fn result_response(id: impl Into<Value>, result: Value) -> Value {
    json!({
        "jsonrpc": VERSION,
        "id": id.into(),
        "result": result,
    })
}

/// Build a JSON-RPC 2.0 error response object.
pub fn error_response(id: impl Into<Value>, error: Value) -> Value {
    json!({
        "jsonrpc": VERSION,
        "id": id.into(),
        "error": error,
    })
}

/// Serialize a JSON-RPC message as a single NDJSON line (terminated with `\n`).
pub fn encode_line(value: &Value) -> String {
    let mut line = value.to_string();
    line.push('\n');
    line
}
