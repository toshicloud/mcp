//! The HTTP seam: [`HttpBackend`] sends one request and streams its answer back, on the calling thread.
//!
//! This crate links no HTTP client, TLS stack or runtime. The embedder brings one, and with it the last word on
//! which hosts may be reached: the crate checks the URLs a server advertises ([`crate::oauth21::guard`]), but only
//! the backend sees the address a name resolves to.

use std::fmt;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use crate::cancel::CancelToken;
use crate::entry::hidden_url;
use crate::error::{ErrorKind, McpError};

/// One HTTP request. Its `Debug` form shows no header value, body or URL secret.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HttpRequest {
    /// `GET`, `POST` or `DELETE`.
    pub method: String,
    /// The absolute URL.
    pub url: String,
    /// Names and values, in order. A name appears as the config or the crate wrote it; match without case.
    pub headers: Vec<(String, String)>,
    /// Empty for none.
    pub body: Vec<u8>,
    /// The longest the whole exchange may take; `None` when only the [`CancelToken`] ends it, as a request that may
    /// stream until its caller's deadline does.
    pub timeout: Option<Duration>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &hidden_url(&self.url))
            .field("headers", &names)
            .field("body_bytes", &self.body.len())
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// One part of a streamed answer: the head, once, then the body in chunks split anywhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpChunk {
    /// The status and headers.
    Head {
        /// The HTTP status.
        status: u16,
        /// Names and values, in order.
        headers: Vec<(String, String)>,
    },
    /// The next bytes of the body, content encoding already undone.
    Body(Vec<u8>),
}

/// A whole answer, as [`HttpBackend::fetch`] gives it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpResponse {
    /// The HTTP status.
    pub status: u16,
    /// Names and values, in order.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

/// Sends HTTP requests for the client. It is shared between threads, and several requests run side by side.
///
/// An implementation must:
///
/// - **not follow redirects**: a `3xx` is an answer like any other. A followed redirect would carry the request's
///   bearer token past the origin it is bound to, and metadata past the checks its URL went through;
/// - never start a request whose `cancel` is already cancelled, and return promptly once it is, from a read it is
///   parked in too ([`CancelToken::on_cancel`]);
/// - apply its own address policy after name resolution.
pub trait HttpBackend: Send + Sync {
    /// Send `request` and hand each part of the answer to `sink` as it arrives, until the answer ends, `sink`
    /// breaks, `cancel` is cancelled or `request.timeout` passes. `Ok` means the answer ended or `sink` broke; an
    /// exchange that failed at any point, after the head included, is an error whose message says why.
    fn stream(
        &self,
        request: &HttpRequest,
        cancel: &CancelToken,
        sink: &mut dyn FnMut(HttpChunk) -> ControlFlow<()>,
    ) -> Result<(), McpError>;

    /// Send `request` and collect its answer, refused past `max_body` bytes. The crate fetches OAuth metadata with
    /// it. The default collects [`stream`](Self::stream).
    fn fetch(
        &self,
        request: &HttpRequest,
        max_body: usize,
        cancel: &CancelToken,
    ) -> Result<HttpResponse, McpError> {
        let mut response: Option<HttpResponse> = None;
        let mut over = false;
        self.stream(request, cancel, &mut |chunk| {
            match chunk {
                HttpChunk::Head { status, headers } => {
                    response = Some(HttpResponse {
                        status,
                        headers,
                        body: Vec::new(),
                    });
                }
                HttpChunk::Body(bytes) => {
                    let body = &mut response.get_or_insert_default().body;
                    if body.len() + bytes.len() > max_body {
                        over = true;
                        return ControlFlow::Break(());
                    }
                    body.extend_from_slice(&bytes);
                }
            }
            ControlFlow::Continue(())
        })?;
        if over {
            return Err(McpError::new(
                ErrorKind::MalformedResponse,
                format!("answered past {max_body} bytes"),
            ));
        }
        response
            .filter(|response| response.status != 0)
            .ok_or_else(|| McpError::new(ErrorKind::MalformedResponse, "no response"))
    }

    /// The backend for a request outside every call, which closing a session when the program stops is: `None` when
    /// this one serves it too. A host that ties each request to the call making it returns one tied to none.
    fn detached(&self) -> Option<Arc<dyn HttpBackend>> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Script(Vec<HttpChunk>);

    impl HttpBackend for Script {
        fn stream(
            &self,
            _: &HttpRequest,
            _: &CancelToken,
            sink: &mut dyn FnMut(HttpChunk) -> ControlFlow<()>,
        ) -> Result<(), McpError> {
            for chunk in &self.0 {
                if sink(chunk.clone()).is_break() {
                    break;
                }
            }
            Ok(())
        }
    }

    #[test]
    fn fetch_collects_a_body_up_to_its_cap_and_refuses_one_past_it() {
        let head = HttpChunk::Head {
            status: 200,
            headers: Vec::new(),
        };
        let web = Script(vec![
            head,
            HttpChunk::Body(b"ab".to_vec()),
            HttpChunk::Body(b"cd".to_vec()),
        ]);
        let get = |max| web.fetch(&HttpRequest::default(), max, &CancelToken::new());
        assert_eq!(get(4).expect("at the cap").body, b"abcd");
        assert!(
            get(3)
                .expect_err("past it")
                .message
                .contains("past 3 bytes")
        );
        let headless = Script(vec![HttpChunk::Body(b"x".to_vec())]);
        assert!(
            headless
                .fetch(&HttpRequest::default(), 9, &CancelToken::new())
                .is_err()
        );
    }

    #[test]
    fn a_requests_debug_form_holds_no_secret() {
        let request = HttpRequest {
            method: "POST".into(),
            url: "https://user:canary-1@mcp.example.com/mcp?key=canary-2".into(),
            headers: vec![("Authorization".into(), "Bearer canary-3".into())],
            body: b"canary-4".to_vec(),
            timeout: None,
        };
        let shown = format!("{request:?}");
        assert!(shown.contains("Authorization") && shown.contains("mcp.example.com"));
        assert!(!shown.contains("canary"), "{shown}");
    }
}
