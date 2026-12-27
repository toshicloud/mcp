//! The one error type every seam speaks, and how each of the crate's own failures becomes it.

use std::fmt;

use serde_json::Value;

use crate::client::Failure;
use crate::elicitation::InvalidParams;
use crate::first_pin::FirstPinDenied;
use crate::oauth21::OAuthError;

/// What went wrong, for a caller to branch on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The input is malformed: a server entry, or an elicitation's params.
    InvalidArgument,
    /// The server wants a bearer token and none is available; the message names where to sign in.
    Unauthenticated,
    /// The server can't be reached, or its connection closed.
    Unreachable,
    /// A person or a policy refused, or nobody could approve.
    PolicyDenied,
    /// The host holds no grant for what was asked.
    NotGranted,
    /// What was approved is no longer what the server lists.
    PreconditionFailed,
    /// The deadline passed.
    Timeout,
    /// The caller cancelled.
    Cancelled,
    /// The server broke the protocol, or answered past a cap.
    MalformedResponse,
    /// The server answered with a JSON-RPC or HTTP error.
    ServerError,
    /// No interactive client is attached to answer a prompt. The only kind that lets a clean, user-level server
    /// bootstrap its first pin without a prompt ([`crate::first_pin`]): return it for nothing else.
    NoClient,
    /// A client was attached and left before it answered.
    Disconnected,
    /// A compare-and-set write lost.
    Conflict,
    /// The thing asked for doesn't exist.
    NotFound,
    /// Anything else.
    Internal,
}

impl ErrorKind {
    /// The kind's stable lowercase name.
    pub fn name(self) -> &'static str {
        match self {
            ErrorKind::InvalidArgument => "invalid_argument",
            ErrorKind::Unauthenticated => "unauthenticated",
            ErrorKind::Unreachable => "unreachable",
            ErrorKind::PolicyDenied => "policy_denied",
            ErrorKind::NotGranted => "not_granted",
            ErrorKind::PreconditionFailed => "precondition_failed",
            ErrorKind::Timeout => "timeout",
            ErrorKind::Cancelled => "cancelled",
            ErrorKind::MalformedResponse => "malformed_response",
            ErrorKind::ServerError => "server_error",
            ErrorKind::NoClient => "no_client",
            ErrorKind::Disconnected => "disconnected",
            ErrorKind::Conflict => "conflict",
            ErrorKind::NotFound => "not_found",
            ErrorKind::Internal => "internal",
        }
    }

    /// Whether the same request may succeed later with nothing changed. It says nothing about safety: a `tools/call`
    /// that timed out, or whose connection closed, may already have run at the server.
    pub fn is_retryable(self) -> bool {
        matches!(self, ErrorKind::Unreachable | ErrorKind::Timeout)
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// An error, with its kind, its words, and the structured detail behind it.
#[derive(Clone, Debug, PartialEq)]
pub struct McpError {
    /// What went wrong.
    pub kind: ErrorKind,
    /// It in words. Text a server wrote is quoted, escaped and cut short.
    pub message: String,
    /// A stable token for why, when there is one, such as [`OAuthError::reason`].
    pub reason: Option<String>,
    /// The structured detail, such as a JSON-RPC error's `data`. A server may have written it: untrusted.
    pub data: Option<Value>,
}

impl McpError {
    /// An error with no reason or data.
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> McpError {
        McpError {
            kind,
            message: message.into(),
            reason: None,
            data: None,
        }
    }

    /// The caller cancelled.
    pub fn cancelled() -> McpError {
        McpError::new(ErrorKind::Cancelled, "it was cancelled")
    }

    /// Whether the same request may succeed later with nothing changed ([`ErrorKind::is_retryable`]).
    pub fn is_retryable(&self) -> bool {
        self.kind.is_retryable()
    }
}

impl fmt::Display for McpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for McpError {}

impl From<Failure> for McpError {
    /// The HTTP transport's own `unauthenticated` answer (its `data.error`) keeps its whole redacted message, which
    /// names where to sign in; any other server error is quoted.
    fn from(failure: Failure) -> McpError {
        let kind = match &failure {
            Failure::Timeout => ErrorKind::Timeout,
            Failure::Cancelled => ErrorKind::Cancelled,
            Failure::Protocol(_) => ErrorKind::MalformedResponse,
            Failure::Closed(_) => ErrorKind::Unreachable,
            Failure::Rpc(_) => ErrorKind::ServerError,
        };
        let mut error = McpError::new(kind, failure.text());
        if let Failure::Rpc(rpc) = failure {
            if let Some(data) = &rpc.data
                && data["error"] == "unauthenticated"
            {
                error.kind = ErrorKind::Unauthenticated;
                error.message = rpc.message;
                error.reason = data["reason"].as_str().map(str::to_owned);
            }
            error.data = rpc.data;
        }
        error
    }
}

impl From<OAuthError> for McpError {
    fn from(error: OAuthError) -> McpError {
        McpError {
            reason: Some(error.reason().to_owned()),
            ..McpError::new(ErrorKind::Unauthenticated, error.to_string())
        }
    }
}

impl From<FirstPinDenied> for McpError {
    fn from(denied: FirstPinDenied) -> McpError {
        match denied {
            FirstPinDenied::Denied(why) => McpError::new(ErrorKind::PolicyDenied, why),
            FirstPinDenied::Cancelled => McpError::cancelled(),
        }
    }
}

impl From<InvalidParams> for McpError {
    fn from(InvalidParams(why): InvalidParams) -> McpError {
        McpError::new(ErrorKind::InvalidArgument, why)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::jsonrpc::RpcError;

    #[test]
    fn each_failure_keeps_its_kind_words_and_detail() {
        for (failure, kind, retryable) in [
            (Failure::Timeout, ErrorKind::Timeout, true),
            (Failure::Cancelled, ErrorKind::Cancelled, false),
            (
                Failure::Protocol("the server sent a batch".into()),
                ErrorKind::MalformedResponse,
                false,
            ),
            (Failure::Closed("gone".into()), ErrorKind::Unreachable, true),
        ] {
            let error = McpError::from(failure.clone());
            assert_eq!((error.kind, error.is_retryable()), (kind, retryable));
            assert_eq!(error.message, failure.text());
        }
        let data = json!({ "x": 1 });
        let error = McpError::from(Failure::Rpc(RpcError {
            code: -32001,
            message: "no\nway".into(),
            data: Some(data.clone()),
        }));
        assert_eq!(error.kind, ErrorKind::ServerError);
        assert_eq!(
            error.message,
            r"the server answered error -32001: 'no\nway'"
        );
        assert_eq!(error.data, Some(data));
    }

    #[test]
    fn an_unauthenticated_answer_keeps_its_whole_message_and_reason() {
        let message = format!("HTTP 401: {}", "sign in ".repeat(40));
        let error = McpError::from(Failure::Rpc(RpcError {
            code: -32000,
            message: message.clone(),
            data: Some(json!({ "error": "unauthenticated", "reason": "auth_required" })),
        }));
        assert_eq!(error.kind, ErrorKind::Unauthenticated);
        assert_eq!(error.message, message);
        assert_eq!(error.reason.as_deref(), Some("auth_required"));
    }
}
