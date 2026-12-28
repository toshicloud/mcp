//! The seam between the MCP client and a server's transport: a [`Transport`] carries JSON-RPC messages both ways, a
//! [`Connector`] opens one for a server entry, and a [`Clock`] tells both the time every deadline is measured on.
//!
//! [`HttpConnector`] opens a streamable HTTP (`shttp`) server over the host's [`HttpBackend`](crate::HttpBackend)
//! ([`crate::http`]), and refuses `stdio` and `sse` servers. An embedder that runs programs, or a test, brings its own
//! [`Connector`].

use std::sync::Arc;
use std::time::Instant;

use serde_json::Value;

use crate::entry::{Entry, Kind};
use crate::host::ClientHost;
use crate::http::HttpTransport;

/// Milliseconds on a monotonic clock. Every deadline the client keeps is a time on it.
pub trait Clock: Send + Sync + 'static {
    /// The time now, in milliseconds since some fixed start.
    fn now_ms(&self) -> u64;

    /// Pause for up to `ms` milliseconds. Tests may override this to advance virtual time.
    fn sleep_ms(&self, ms: u64) {
        if ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
    }
}

/// The process's monotonic clock, counted from when it was made.
#[derive(Debug)]
pub struct SystemClock {
    start: Instant,
}

impl Default for SystemClock {
    fn default() -> SystemClock {
        SystemClock {
            start: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// What [`Transport::receive`] got.
#[derive(Clone, Debug, PartialEq)]
pub enum Received {
    /// One message, still to be checked as JSON-RPC.
    Message(Value),
    /// Bytes that aren't JSON at all, and why.
    Unreadable(String),
    /// Nothing came before the time asked for.
    Timeout,
    /// The transport is gone, and why; nothing more will come.
    Closed(String),
}

/// A connection to one MCP server, carrying one JSON-RPC message at a time each way.
pub trait Transport: Send {
    /// Send `message` under `host`, the calling call's own host: a shared instance outlives the call that opened
    /// it, so each fetch carries the scope of the call that makes it, never the one that first opened the server.
    /// An error means the transport can't carry it, and why.
    fn send(&mut self, message: &Value, host: Option<&ClientHost>) -> Result<(), String>;

    /// The next message the server sent, waiting until `until_ms` on the shared [`Clock`] at the latest.
    fn receive(&mut self, until_ms: u64) -> Received;

    /// The protocol version later requests carry, `None` for none (a legacy `initialize` goes without one), and
    /// whether the server may keep a session (`Mcp-Session-Id` on HTTP), which only a legacy server gets.
    fn set_version(&mut self, version: Option<&str>, sessions: bool) {
        let _ = (version, sessions);
    }

    /// Stop carrying the answer to request `id`, which the client gave up on: what reads it is closed, so a server
    /// that never answers holds no connection past the request's deadline. A late answer is never delivered, and
    /// no other request is touched.
    fn abandon(&mut self, id: i64) {
        let _ = id;
    }

    /// Wait until the last notification sent is taken, as the next message would before it goes, so a notice sent
    /// as a call ends goes out while that call is still in flight: a host may refuse a call's requests once it ends.
    /// A transport that sends on the caller's thread has nothing to wait for.
    fn flush(&mut self) {}

    /// Close the connection under `host`, the closing call's own, `None` at the program's stop, outside every
    /// call. A legacy HTTP session is ended with a DELETE before this returns, while that call is still in flight:
    /// a host may refuse a call's requests once it ends.
    fn close(&mut self, host: Option<&ClientHost>) {
        let _ = host;
    }
}

/// Opens a [`Transport`] to a server entry.
pub trait Connector: Send + Sync + 'static {
    /// A transport to `entry`'s server; an error says why none opens, and becomes the server's status. A
    /// transport that goes through the host takes the caller's on each [`Transport::send`] instead, so a
    /// server shared by several sessions fetches under whichever session is calling.
    fn connect(&self, entry: &Entry) -> Result<Box<dyn Transport>, String>;

    /// Why this connector never opens a server of `kind`, `None` when it may. The status of such a server says so
    /// before any start is tried, and it is neither advertised to the model nor listed for tools.
    fn unsupported_reason(&self, kind: Kind) -> Option<&'static str> {
        let _ = kind;
        None
    }
}

/// Opens `shttp` servers over the host's [`HttpBackend`](crate::HttpBackend), nothing else.
pub struct HttpConnector {
    clock: Arc<dyn Clock>,
}

impl HttpConnector {
    /// A connector whose transports wait on `clock`.
    pub fn new(clock: Arc<dyn Clock>) -> HttpConnector {
        HttpConnector { clock }
    }
}

impl Connector for HttpConnector {
    fn connect(&self, entry: &Entry) -> Result<Box<dyn Transport>, String> {
        if let Some(reason) = self.unsupported_reason(entry.kind) {
            return Err(reason.to_string());
        }
        Ok(Box::new(HttpTransport::new(entry, Arc::clone(&self.clock))))
    }

    fn unsupported_reason(&self, kind: Kind) -> Option<&'static str> {
        match kind {
            Kind::Shttp => None,
            Kind::Stdio => {
                Some("stdio servers aren't served by the HTTP connector: it runs no program")
            }
            Kind::Sse => Some("the HTTP+SSE transport isn't served; reach the server over shttp"),
        }
    }
}
