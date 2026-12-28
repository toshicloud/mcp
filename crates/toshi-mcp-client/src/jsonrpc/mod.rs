//! JSON-RPC 2.0 as MCP uses it: the client's side here, a server's framing in [`server`], and the strict frame
//! codec both build on in [`frame`] and [`codec`].

use serde_json::{Map, Value, json};

pub mod codec;
pub mod frame;

use self::frame::{Frame, FrameError, InboundMessage, parse_inbound};

pub use self::codec::{
    INTERNAL_ERROR, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, PARSE_ERROR, VERSION,
};
pub use self::frame::{Frame as ClientMessage, Id, RpcError};

pub use self::{
    ClientMessage as Message, mcp_notification as notification, parse_client_message as parse,
};

/// Maximum single MCP message size (4 MiB). Larger payloads are refused unread.
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// A JSON object written as text with members kept in insertion order, allowing pre-serialized
/// raw JSON values to retain their own key order.
#[derive(Default)]
pub struct Object {
    text: String,
}

impl Object {
    /// Add `key` with serialized `value`.
    pub fn value(self, key: &str, value: &Value) -> Object {
        self.raw(key, &value.to_string())
    }

    /// Add `key` with raw JSON text `raw`.
    pub fn raw(mut self, key: &str, raw: &str) -> Object {
        self.text.push(if self.text.is_empty() { '{' } else { ',' });
        self.text.push_str(&Value::from(key).to_string());
        self.text.push(':');
        self.text.push_str(raw);
        self
    }

    /// Add every member of `members` in iteration order.
    pub fn members(self, members: &Map<String, Value>) -> Object {
        members
            .iter()
            .fold(self, |object, (key, value)| object.value(key, value))
    }

    /// Finish the JSON object string.
    pub fn finish(mut self) -> String {
        if self.text.is_empty() {
            return "{}".to_string();
        }
        self.text.push('}');
        self.text
    }
}

/// An incoming JSON-RPC 2.0 message read by an MCP server from a client HTTP/stdio body.
#[derive(Debug)]
pub enum ServerInbound {
    /// A request expecting one response under `id`.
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
    /// A response from the client.
    Response,
}

/// Format an MCP JSON-RPC error response body as a JSON string.
pub fn error_json(id: Option<&Value>, code: i64, message: &str, data: Option<Value>) -> String {
    let mut error = json!({"code": code, "message": message});
    if let (Some(data), Some(object)) = (data, error.as_object_mut()) {
        object.insert("data".into(), data);
    }
    json!({"jsonrpc": VERSION, "id": id.cloned().unwrap_or(Value::Null), "error": error})
        .to_string()
}

/// Format an MCP JSON-RPC success response body whose `result` is pre-serialized JSON `result`.
pub fn result_json(id: &Value, result: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#)
}

/// Parse an HTTP/stdio body from an MCP client into a [`ServerInbound`] and its UTF-8 text,
/// returning a ready-to-send JSON-RPC error response string on refusal.
pub fn read_server_inbound(body: &[u8], max_bytes: usize) -> Result<(ServerInbound, &str), String> {
    if body.len() > max_bytes {
        return Err(error_json(
            None,
            INVALID_REQUEST,
            &format!("the message is larger than {max_bytes} bytes"),
            None,
        ));
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return Err(error_json(
            None,
            PARSE_ERROR,
            "the message is not UTF-8",
            None,
        ));
    };
    if text.trim().is_empty() {
        return Err(error_json(
            None,
            PARSE_ERROR,
            "the message is not JSON: empty body",
            None,
        ));
    }
    match parse_inbound(body) {
        Ok(Some(InboundMessage::Request { id, method, params })) => {
            Ok((ServerInbound::Request { id, method, params }, text))
        }
        Ok(Some(InboundMessage::Notification { method, params })) => {
            Ok((ServerInbound::Notification { method, params }, text))
        }
        Ok(Some(InboundMessage::Response { .. })) | Ok(None) => Ok((ServerInbound::Response, text)),
        Err(refusal) => {
            if refusal.reply.is_none() {
                // JSON-RPC notifications are never answered with an error.
                return Ok((ServerInbound::Response, text));
            }
            Err(error_json(
                refusal.reply.as_ref(),
                refusal.code,
                &refusal.message,
                None,
            ))
        }
    }
}

/// Parse one JSON value sent by an MCP server, delegating to [`Frame::parse_value`] and returning
/// a static error string that quotes nothing the server sent.
pub fn parse_client_message(value: &Value) -> Result<ClientMessage, String> {
    Frame::parse_value(value).map_err(|err| map_client_frame_error(value, err))
}

fn map_client_frame_error(value: &Value, err: FrameError) -> String {
    match err {
        FrameError::NotJson(_) | FrameError::NotObject => {
            if value.is_array() {
                "a batch, which MCP doesn't use"
            } else {
                "a message that isn't a JSON object"
            }
        }
        FrameError::BadVersion => "a message without \"jsonrpc\": \"2.0\"",
        FrameError::BadId => match value.get("id") {
            Some(Value::Null) => "a null id",
            Some(Value::Number(_)) => "an id that is a number but not an integer",
            _ => "an id that is neither a string nor an integer",
        },
        FrameError::BadShape("method") => "a method that isn't a non-empty string",
        FrameError::BadShape("params") => "params that are neither an object nor an array",
        FrameError::BadShape("id") => "a response without an id",
        FrameError::BadShape("error") => "an error that isn't an object",
        FrameError::BadShape("error.code") => "an error without an integer code",
        FrameError::BadShape("error.message") => "an error without a string message",
        FrameError::BadShape("result/error") => {
            if value.get("method").is_some() {
                "a request that also holds a result or an error"
            } else if value.get("result").is_some() && value.get("error").is_some() {
                "a response with both a result and an error"
            } else {
                "a response with neither a result nor an error"
            }
        }
        FrameError::BadShape(_) => "a malformed JSON-RPC message",
    }
    .to_owned()
}

/// Build an MCP notification omitting `params` when it is `Value::Null`.
pub fn mcp_notification(method: &str, params: Value) -> Value {
    let mut message = Map::new();
    message.insert("jsonrpc".to_string(), json!(VERSION));
    message.insert("method".to_string(), json!(method));
    if !params.is_null() {
        message.insert("params".to_string(), params);
    }
    Value::Object(message)
}

/// MCP's `UnsupportedProtocolVersionError`: the request's protocol version is one the server doesn't serve.
pub const UNSUPPORTED_VERSION: i64 = -32022;

/// A request with integer id `id`.
pub fn request(id: i64, method: &str, params: Value) -> Value {
    codec::request(id, method, params)
}

/// The answer `result` to request `id`.
pub fn result(id: &Id, result: Value) -> Value {
    codec::result_response(id.to_json(), result)
}

/// The error answer to request `id`.
pub fn error(id: &Id, code: i64, message: &str) -> Value {
    codec::error_response(id.to_json(), json!({ "code": code, "message": message }))
}

/// The framing an MCP server reads and answers with.
pub mod server {
    use serde_json::Value;

    pub use super::UNSUPPORTED_VERSION;
    pub use super::{
        INTERNAL_ERROR, INVALID_PARAMS, INVALID_REQUEST, MAX_MESSAGE_BYTES, METHOD_NOT_FOUND,
        Object, PARSE_ERROR, ServerInbound as Message, result_json as result,
    };

    /// MCP: the `MCP-Protocol-Version` header and the request's `_meta` name different versions.
    pub const HEADER_MISMATCH: i64 = -32020;

    /// An error response, ready to send.
    #[derive(Debug, Clone, PartialEq)]
    pub struct Refusal(pub String);

    /// `body` read as one JSON-RPC message, with its text, or the error response to send for it.
    pub fn read(body: &[u8]) -> Result<(Message, &str), Refusal> {
        super::read_server_inbound(body, MAX_MESSAGE_BYTES).map_err(Refusal)
    }

    /// The error response for request `id` (`null` when it's unknown).
    pub fn error(id: Option<&Value>, code: i64, message: &str, data: Option<Value>) -> Refusal {
        Refusal(super::error_json(id, code, message, data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_object_keeps_its_raw_members_as_written() {
        let text = Object::default()
            .value("a", &json!("x\"y"))
            .raw("schema", r#"{"z":1,"a":2}"#)
            .finish();
        assert_eq!(text, r#"{"a":"x\"y","schema":{"z":1,"a":2}}"#);
        let read: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(read["schema"]["z"], 1);
        assert_eq!(Object::default().finish(), "{}");
    }

    #[test]
    fn parses_server_and_client_mcp_messages() {
        let (msg, _) = read_server_inbound(
            br#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#,
            MAX_MESSAGE_BYTES,
        )
        .expect("parses");
        assert!(matches!(msg, ServerInbound::Request { .. }));
        assert!(read_server_inbound(b"[]", MAX_MESSAGE_BYTES).is_err());

        let parsed = parse_client_message(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {"ok": true}
        }))
        .expect("parses");
        assert!(matches!(parsed, ClientMessage::Response { .. }));
    }
}
