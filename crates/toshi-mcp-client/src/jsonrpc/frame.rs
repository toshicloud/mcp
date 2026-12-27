//! NDJSON bounded line reading and strict JSON-RPC 2.0 frame parsing/serialization.
//!
//! Pure `std` + `serde_json` framing with no I/O of its own beyond the reader it is given.

use std::fmt;
use std::io::{self, BufRead, ErrorKind};

use serde_json::{Map, Value};

use super::codec::{
    INVALID_PARAMS, INVALID_REQUEST, PARSE_ERROR, VERSION, encode_line, is_integer_id,
};

/// One line off a byte stream.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    /// A whole line, without its trailing `\n` or `\r\n`.
    Text(Vec<u8>),
    /// A line longer than the cap; its bytes were drained up to the newline and dropped.
    TooLong,
}

/// Reads an NDJSON byte stream one line at a time, capping buffered bytes per line at `cap`.
pub struct Lines<R> {
    reader: R,
    cap: usize,
}

impl<R: BufRead> Lines<R> {
    /// Wrap `reader` with a per-line byte limit of `cap`.
    pub fn new(reader: R, cap: usize) -> Lines<R> {
        Lines { reader, cap }
    }

    /// Read the next line, or `None` at EOF. A trailing line without `\n` is returned as a line.
    pub fn next_line(&mut self) -> io::Result<Option<Line>> {
        let mut line = Vec::new();
        let mut over = false;
        loop {
            let available = match self.reader.fill_buf() {
                Ok(available) => available,
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            if available.is_empty() {
                if line.is_empty() && !over {
                    return Ok(None);
                }
                return Ok(Some(finished(line, over)));
            }
            let newline = available.iter().position(|byte| *byte == b'\n');
            let chunk = &available[..newline.unwrap_or(available.len())];
            if !over {
                if line.len() + chunk.len() > self.cap {
                    over = true;
                    line = Vec::new();
                } else {
                    line.extend_from_slice(chunk);
                }
            }
            let used = newline.map_or(chunk.len(), |at| at + 1);
            self.reader.consume(used);
            if newline.is_some() {
                return Ok(Some(finished(line, over)));
            }
        }
    }
}

fn finished(mut line: Vec<u8>, over: bool) -> Line {
    if over {
        return Line::TooLong;
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Line::Text(line)
}

/// A JSON-RPC 2.0 request id: integer or string.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Id {
    /// An integer id.
    Number(i64),
    /// A string id.
    Text(String),
}

impl Id {
    /// Parse an id from a JSON value (`i64` or `String`).
    pub fn read(value: &Value) -> Result<Id, FrameError> {
        match value {
            Value::Number(number) => number.as_i64().map(Id::Number).ok_or(FrameError::BadId),
            Value::String(text) => Ok(Id::Text(text.clone())),
            _ => Err(FrameError::BadId),
        }
    }

    /// Encode the id as JSON.
    pub fn to_json(&self) -> Value {
        match self {
            Id::Number(number) => Value::from(*number),
            Id::Text(text) => Value::from(text.clone()),
        }
    }
}

impl fmt::Display for Id {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Id::Number(number) => write!(f, "{number}"),
            Id::Text(text) => write!(f, "{text:?}"),
        }
    }
}

/// A JSON-RPC 2.0 error object.
#[derive(Clone, Debug, PartialEq)]
pub struct RpcError {
    /// Error code (such as `-32601` for method not found).
    pub code: i64,
    /// Human-readable error message.
    pub message: String,
    /// Optional structured error data.
    pub data: Option<Value>,
}

impl RpcError {
    /// Construct an error with a code, message, and no `data`.
    pub fn new(code: i64, message: impl Into<String>) -> RpcError {
        RpcError {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// Parse an `RpcError` from a JSON value.
    pub fn read(value: &Value) -> Result<RpcError, FrameError> {
        let Value::Object(object) = value else {
            return Err(FrameError::BadShape("error"));
        };
        let code = object
            .get("code")
            .and_then(Value::as_i64)
            .ok_or(FrameError::BadShape("error.code"))?;
        let message = object
            .get("message")
            .and_then(Value::as_str)
            .ok_or(FrameError::BadShape("error.message"))?;
        Ok(RpcError {
            code,
            message: message.to_owned(),
            data: object.get("data").cloned(),
        })
    }

    /// Encode this error as a JSON object.
    pub fn to_json(&self) -> Value {
        let mut object = Map::new();
        object.insert("code".to_owned(), Value::from(self.code));
        object.insert("message".to_owned(), Value::from(self.message.clone()));
        if let Some(data) = &self.data {
            object.insert("data".to_owned(), data.clone());
        }
        Value::Object(object)
    }
}

/// A strict JSON-RPC 2.0 frame.
#[derive(Clone, Debug, PartialEq)]
pub enum Frame {
    /// A request expecting a response matching `id`.
    Request {
        id: Id,
        method: String,
        params: Value,
    },
    /// A notification expecting no response.
    Notification { method: String, params: Value },
    /// A response to a prior request.
    Response {
        id: Id,
        outcome: Result<Value, RpcError>,
    },
}

impl Frame {
    /// Construct a request frame.
    pub fn request(id: Id, method: impl Into<String>, params: Value) -> Frame {
        Frame::Request {
            id,
            method: method.into(),
            params,
        }
    }

    /// Construct a notification frame.
    pub fn notification(method: impl Into<String>, params: Value) -> Frame {
        Frame::Notification {
            method: method.into(),
            params,
        }
    }

    /// Construct a success response frame.
    pub fn result(id: Id, result: Value) -> Frame {
        Frame::Response {
            id,
            outcome: Ok(result),
        }
    }

    /// Construct an error response frame.
    pub fn error(id: Id, error: RpcError) -> Frame {
        Frame::Response {
            id,
            outcome: Err(error),
        }
    }

    /// Parse one NDJSON line as a strict JSON-RPC 2.0 frame.
    pub fn parse(line: &[u8]) -> Result<Frame, FrameError> {
        let text =
            std::str::from_utf8(line).map_err(|error| FrameError::NotJson(error.to_string()))?;
        let value: Value = serde_json::from_str(text.trim())
            .map_err(|error| FrameError::NotJson(error.to_string()))?;
        Self::parse_value(&value)
    }

    /// Parse a decoded JSON value as a strict JSON-RPC 2.0 frame.
    pub fn parse_value(value: &Value) -> Result<Frame, FrameError> {
        let Value::Object(object) = value else {
            return Err(FrameError::NotObject);
        };
        if object.get("jsonrpc").and_then(Value::as_str) != Some(VERSION) {
            return Err(FrameError::BadVersion);
        }
        match object.get("method") {
            Some(Value::String(method)) => {
                if method.is_empty() {
                    return Err(FrameError::BadShape("method"));
                }
                if object.contains_key("result") || object.contains_key("error") {
                    return Err(FrameError::BadShape("result/error"));
                }
                let params = match object.get("params") {
                    None => Value::Null,
                    Some(value @ (Value::Object(_) | Value::Array(_))) => value.clone(),
                    Some(_) => return Err(FrameError::BadShape("params")),
                };
                match object.get("id") {
                    None => Ok(Frame::notification(method.clone(), params)),
                    Some(id) => Ok(Frame::request(Id::read(id)?, method.clone(), params)),
                }
            }
            Some(_) => Err(FrameError::BadShape("method")),
            None => {
                let id = Id::read(object.get("id").ok_or(FrameError::BadShape("id"))?)?;
                match (object.get("result"), object.get("error")) {
                    (Some(result), None) => Ok(Frame::result(id, result.clone())),
                    (None, Some(error)) => Ok(Frame::error(id, RpcError::read(error)?)),
                    _ => Err(FrameError::BadShape("result/error")),
                }
            }
        }
    }

    /// Encode this frame as one NDJSON line ending with `\n`.
    pub fn to_line(&self) -> String {
        let mut object = Map::new();
        object.insert("jsonrpc".to_owned(), Value::from(VERSION));
        match self {
            Frame::Request { id, method, params } => {
                object.insert("id".to_owned(), id.to_json());
                object.insert("method".to_owned(), Value::from(method.clone()));
                if !params.is_null() {
                    object.insert("params".to_owned(), params.clone());
                }
            }
            Frame::Notification { method, params } => {
                object.insert("method".to_owned(), Value::from(method.clone()));
                if !params.is_null() {
                    object.insert("params".to_owned(), params.clone());
                }
            }
            Frame::Response { id, outcome } => {
                object.insert("id".to_owned(), id.to_json());
                match outcome {
                    Ok(result) => {
                        object.insert("result".to_owned(), result.clone());
                    }
                    Err(error) => {
                        object.insert("error".to_owned(), error.to_json());
                    }
                }
            }
        }
        encode_line(&Value::Object(object))
    }
}

/// Why a line is not a valid JSON-RPC 2.0 frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Not valid UTF-8 / JSON.
    NotJson(String),
    /// Valid JSON, but not a single JSON object (e.g., batch array or scalar).
    NotObject,
    /// Missing or non-`"2.0"` `jsonrpc` field.
    BadVersion,
    /// A required or structural member is missing or of the wrong type.
    BadShape(&'static str),
    /// Request/response `id` is neither a string nor an `i64`.
    BadId,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::NotJson(error) => write!(f, "not JSON: {error}"),
            FrameError::NotObject => write!(f, "not one JSON object"),
            FrameError::BadVersion => write!(f, "jsonrpc is not \"2.0\""),
            FrameError::BadShape(member) => write!(f, "{member} is missing or of the wrong type"),
            FrameError::BadId => write!(f, "id is neither an integer nor a string"),
        }
    }
}

impl std::error::Error for FrameError {}

/// An inbound server-side JSON-RPC message whose `params` is required to be a JSON object
/// (or omitted), with blank lines ignored as `Ok(None)`.
#[derive(Debug, PartialEq)]
pub enum InboundMessage {
    /// A request expecting a response under `id` (string or integer).
    Request {
        id: Value,
        method: String,
        params: Map<String, Value>,
    },
    /// A notification expecting no response.
    Notification {
        method: String,
        params: Map<String, Value>,
    },
    /// A response message (valid JSON-RPC 2.0 response with `id` and `result` xor `error`).
    Response {
        id: Value,
        outcome: Result<Value, RpcError>,
    },
}

/// A refused inbound JSON-RPC line with its JSON-RPC error code and reply target id.
#[derive(Debug, Clone, PartialEq)]
pub struct InboundRefusal {
    /// Reply id: the usable request `id`, `Some(Value::Null)` when unrecoverable, or `None` for
    /// a notification (which JSON-RPC never answers).
    pub reply: Option<Value>,
    /// JSON-RPC error code (`-32700`, `-32600`, or `-32602`).
    pub code: i64,
    /// Human-readable reason.
    pub message: String,
    /// True when `params` was present on a call but not a JSON object (`INVALID_PARAMS`).
    pub invalid_params: bool,
}

impl InboundRefusal {
    fn unanswerable(code: i64, message: impl Into<String>) -> Self {
        Self {
            reply: Some(Value::Null),
            code,
            message: message.into(),
            invalid_params: false,
        }
    }
}

/// Parse one NDJSON line as an [`InboundMessage`], returning `Ok(None)` for blank lines and
/// `Err(InboundRefusal)` with JSON-RPC error codes for malformed lines, batches, bad ids, or
/// non-object params.
pub fn parse_inbound(line: &[u8]) -> Result<Option<InboundMessage>, InboundRefusal> {
    if line.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let value: Value = serde_json::from_slice(line).map_err(|error| {
        InboundRefusal::unanswerable(PARSE_ERROR, format!("the line is not JSON: {error}"))
    })?;
    let mut object = match value {
        Value::Object(object) => object,
        Value::Array(_) => {
            return Err(InboundRefusal::unanswerable(
                INVALID_REQUEST,
                "a batch is not served: send one message per line",
            ));
        }
        _ => {
            return Err(InboundRefusal::unanswerable(
                INVALID_REQUEST,
                "a message is a JSON object",
            ));
        }
    };
    let id = match object.remove("id") {
        None => None,
        Some(id) if is_integer_id(&id) => Some(id),
        Some(_) => {
            return Err(InboundRefusal::unanswerable(
                INVALID_REQUEST,
                "id is a string or a whole number",
            ));
        }
    };
    let refuse = |message: &str| InboundRefusal {
        reply: Some(id.clone().unwrap_or(Value::Null)),
        code: INVALID_REQUEST,
        message: message.to_owned(),
        invalid_params: false,
    };
    if object.get("jsonrpc").and_then(Value::as_str) != Some(VERSION) {
        return Err(refuse("jsonrpc is \"2.0\""));
    }
    let answer = object.contains_key("result") || object.contains_key("error");
    let method = match object.remove("method") {
        None => {
            if let Some(response_id) = id.as_ref() {
                match (object.remove("result"), object.remove("error")) {
                    (Some(result), None) => {
                        return Ok(Some(InboundMessage::Response {
                            id: response_id.clone(),
                            outcome: Ok(result),
                        }));
                    }
                    (None, Some(error)) => {
                        // Malformed error objects on a response are ignored cleanly (`Ok(None)`)
                        // because JSON-RPC never answers a response with an error.
                        let Ok(rpc_error) = RpcError::read(&error) else {
                            return Ok(None);
                        };
                        return Ok(Some(InboundMessage::Response {
                            id: response_id.clone(),
                            outcome: Err(rpc_error),
                        }));
                    }
                    _ => {}
                }
            }
            return Err(refuse(
                "a message has a method, or an id with one of result and error",
            ));
        }
        Some(Value::String(method)) if !method.is_empty() => method,
        Some(_) => return Err(refuse("method is a string that names one")),
    };
    if answer {
        return Err(refuse("a call carries no result or error"));
    }
    let params = match object.remove("params") {
        None => Map::new(),
        Some(Value::Object(params)) => params,
        Some(_) => {
            return Err(InboundRefusal {
                reply: id,
                code: INVALID_PARAMS,
                message: "params is an object".to_owned(),
                invalid_params: true,
            });
        }
    };
    Ok(Some(match id {
        Some(id) => InboundMessage::Request { id, method, params },
        None => InboundMessage::Notification { method, params },
    }))
}

#[cfg(test)]
mod tests {
    use std::io;

    use serde_json::json;

    use super::*;

    fn read_lines(input: &[u8], cap: usize) -> Vec<Line> {
        let mut reader = Lines::new(io::BufReader::with_capacity(4, input), cap);
        let mut read = Vec::new();
        while let Some(line) = reader.next_line().expect("an in-memory read") {
            read.push(line);
        }
        read
    }

    fn refused(line: &str) -> InboundRefusal {
        parse_inbound(line.as_bytes()).expect_err("the line is refused")
    }

    #[test]
    fn a_line_at_the_cap_is_read_and_one_past_it_is_dropped_to_its_newline() {
        let read = read_lines(b"12345\n123456\nok\r\n", 5);
        assert_eq!(
            read,
            vec![
                Line::Text(b"12345".to_vec()),
                Line::TooLong,
                Line::Text(b"ok".to_vec()),
            ]
        );
    }

    #[test]
    fn a_last_line_without_a_newline_is_still_a_line() {
        assert_eq!(
            read_lines(b"a\nbc", 8),
            vec![Line::Text(b"a".to_vec()), Line::Text(b"bc".to_vec())]
        );
        assert_eq!(read_lines(b"abcdefghij", 4), vec![Line::TooLong]);
        assert!(read_lines(b"", 4).is_empty());
    }

    #[test]
    fn inbound_request_notification_and_refusals() {
        let request = parse_inbound(
            br#"{"jsonrpc":"2.0","id":7,"method":"session/new","params":{"cwd":"/w"}}"#,
        );
        assert!(matches!(
            request,
            Ok(Some(InboundMessage::Request { id, method, .. })) if id == json!(7) && method == "session/new"
        ));
        assert!(matches!(parse_inbound(b"  "), Ok(None)));
        assert_eq!(refused("{\"jsonrpc\":").code, PARSE_ERROR);
        assert_eq!(
            refused(r#"[{"jsonrpc":"2.0","id":1,"method":"initialize"}]"#).code,
            INVALID_REQUEST
        );
        for id in ["null", "1.5", "true", "{}", "[1]"] {
            let r = refused(&format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"initialize"}}"#
            ));
            assert_eq!((r.reply, r.code), (Some(Value::Null), INVALID_REQUEST));
        }
        let bad_params =
            refused(r#"{"jsonrpc":"2.0","id":2,"method":"session/new","params":["/w"]}"#);
        assert_eq!(
            (bad_params.reply, bad_params.code),
            (Some(json!(2)), INVALID_PARAMS)
        );
        let unanswered = refused(r#"{"jsonrpc":"2.0","method":"session/cancel","params":"s"}"#);
        assert!(unanswered.reply.is_none());
    }

    #[test]
    fn frame_roundtrips_requests_and_responses() {
        let req = Frame::request(Id::Number(1), "session/prompt", json!({"x": 1}));
        let parsed = Frame::parse(req.to_line().as_bytes()).expect("parses");
        assert_eq!(parsed, req);

        let err = Frame::error(Id::Text("a".into()), RpcError::new(-32601, "missing"));
        assert_eq!(Frame::parse(err.to_line().as_bytes()).expect("parses"), err);

        assert_eq!(
            Frame::parse_value(&json!({"jsonrpc": "2.0", "method": "ping", "params": "scalar"})),
            Err(FrameError::BadShape("params"))
        );
        assert_eq!(
            Frame::parse_value(&json!({"jsonrpc": "2.0", "method": "ping", "params": null})),
            Err(FrameError::BadShape("params"))
        );
        assert_eq!(
            Frame::parse_value(&json!({"jsonrpc": "2.0", "method": "ping"})),
            Ok(Frame::notification("ping", Value::Null))
        );
    }

    #[test]
    fn inbound_parses_result_and_error_responses_and_ignores_malformed_error_objects() {
        let ok = parse_inbound(br#"{"jsonrpc":"2.0","id":"r-1","result":{"ok":true}}"#)
            .expect("valid result");
        assert_eq!(
            ok,
            Some(InboundMessage::Response {
                id: json!("r-1"),
                outcome: Ok(json!({"ok": true})),
            })
        );
        let err = parse_inbound(
            br#"{"jsonrpc":"2.0","id":9,"error":{"code":-32000,"message":"denied","data":{"k":1}}}"#,
        )
        .expect("valid error");
        assert_eq!(
            err,
            Some(InboundMessage::Response {
                id: json!(9),
                outcome: Err(RpcError {
                    code: -32000,
                    message: "denied".to_owned(),
                    data: Some(json!({"k": 1})),
                }),
            })
        );
        assert_eq!(
            parse_inbound(br#"{"jsonrpc":"2.0","id":"r-2","error":"not-an-object"}"#)
                .expect("malformed response error ignored cleanly"),
            None
        );
    }
}
