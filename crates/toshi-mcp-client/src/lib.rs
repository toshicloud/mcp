//! `toshi-mcp-client`: a hardened, synchronous Model Context Protocol client core.
//!
//! It speaks MCP `2026-07-28`, and the legacy versions back to `2025-03-26`, over JSON-RPC 2.0 and Streamable HTTP,
//! with no async runtime and no HTTP client of its own: the embedder lends both through small traits.
//!
//! **The protocol.** [`client`] runs the handshake and each request under a deadline; [`http`] is the Streamable
//! HTTP [`Transport`]; [`tasks`] polls long-running tool calls; [`jsonrpc`] is the strict framing under them.
//!
//! **What a server may not do.** [`first_pin`] and [`pin`] hash a server's catalog, ask before it is first used, and
//! refuse one that changed since. [`elicitation`] checks, cleans and attributes a server's own prompts.
//! [`oauth21`] and [`oauth21_flow`] discover where to sign in without following a server to a private address.
//! [`registry`], [`result`] and [`names`] turn what a server lists and answers into bounded, untrusted-marked values,
//! and [`redactor`] keeps an entry's secrets out of all of it.
//!
//! **The seams.** A [`ClientHost`] bundles what a call lends the client: an [`HttpBackend`], a [`TokenProvider`], an
//! [`ElicitationHandler`], a [`PinStore`] and a [`FirstPinHandler`]. Each is optional and a missing one fails closed.
//! [`Transport`], [`Connector`] and [`Clock`] are seams too, so a test needs neither a network nor real time.

#![forbid(unsafe_code)]

pub mod backend;
pub mod cache;
pub mod cancel;
pub mod client;
mod digest;
pub mod elicitation;
pub mod entry;
pub mod error;
pub mod first_pin;
pub mod host;
pub mod http;
pub mod jsonrpc;
pub mod names;
pub mod oauth21;
pub mod oauth21_flow;
pub mod pin;
pub mod redactor;
pub mod registry;
pub mod result;
pub mod tasks;
pub mod transport;

pub use toshi_json_schema::compact;

pub use backend::{HttpBackend, HttpChunk, HttpRequest, HttpResponse};
pub use cancel::CancelToken;
pub use client::{Client, ClientInfo, Failure};
pub use elicitation::{ElicitationAnswer, ElicitationHandler, ElicitationPrompt};
pub use entry::{Entry, Kind, Origin, ServerConfig};
pub use error::{ErrorKind, McpError};
pub use first_pin::{
    FirstPinDecision, FirstPinHandler, FirstPinPrompt, FirstPinReply, PinStore, StoredPin,
};
pub use host::ClientHost;
pub use oauth21_flow::{AppliedAuthorization, TokenProvider};
pub use transport::{Clock, Connector, HttpConnector, Received, SystemClock, Transport};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}
