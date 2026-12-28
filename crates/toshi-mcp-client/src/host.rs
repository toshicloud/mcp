//! What the embedder lends the client for one call: HTTP, tokens, prompts and durable pins.

use std::fmt;
use std::sync::Arc;

use crate::backend::HttpBackend;
use crate::elicitation::ElicitationHandler;
use crate::first_pin::{FirstPinHandler, PinStore};
use crate::oauth21_flow::TokenProvider;

/// The seams one call reaches the outside world through. Every one is optional, and a missing one fails closed: no
/// HTTP backend sends nothing, no token provider leaves a `401` unauthenticated, no elicitation handler answers a
/// server's prompt with `cancel`, and no pin store or first-pin handler approves no server.
///
/// A [`Client`](crate::client::Client) may outlive the call that opened it and serve several, so it takes the
/// calling call's host before each request ([`set_host`](crate::client::Client::set_host)): whatever a host ties to
/// one call (its session, its grants) is never another call's.
#[derive(Clone, Default)]
pub struct ClientHost {
    http: Option<Arc<dyn HttpBackend>>,
    tokens: Option<Arc<dyn TokenProvider>>,
    elicitation: Option<Arc<dyn ElicitationHandler>>,
    pins: Option<Arc<dyn PinStore>>,
    first_pin: Option<Arc<dyn FirstPinHandler>>,
}

impl ClientHost {
    /// A host that lends nothing yet.
    pub fn new() -> ClientHost {
        ClientHost::default()
    }

    /// Send HTTP requests through `http`.
    pub fn with_http(mut self, http: Arc<dyn HttpBackend>) -> ClientHost {
        self.http = Some(http);
        self
    }

    /// Get OAuth bearer tokens from `tokens`.
    pub fn with_tokens(mut self, tokens: Arc<dyn TokenProvider>) -> ClientHost {
        self.tokens = Some(tokens);
        self
    }

    /// Put a server's own prompts to `elicitation`; the client advertises the capability only with one.
    pub fn with_elicitation(mut self, elicitation: Arc<dyn ElicitationHandler>) -> ClientHost {
        self.elicitation = Some(elicitation);
        self
    }

    /// Keep approved catalogs in `pins`.
    pub fn with_pins(mut self, pins: Arc<dyn PinStore>) -> ClientHost {
        self.pins = Some(pins);
        self
    }

    /// Ask `first_pin` before a server's catalog is approved.
    pub fn with_first_pin(mut self, first_pin: Arc<dyn FirstPinHandler>) -> ClientHost {
        self.first_pin = Some(first_pin);
        self
    }

    /// The HTTP backend.
    pub fn http(&self) -> Option<&Arc<dyn HttpBackend>> {
        self.http.as_ref()
    }

    /// The token provider.
    pub fn tokens(&self) -> Option<&Arc<dyn TokenProvider>> {
        self.tokens.as_ref()
    }

    /// The elicitation handler.
    pub fn elicitation(&self) -> Option<&Arc<dyn ElicitationHandler>> {
        self.elicitation.as_ref()
    }

    /// The pin store.
    pub fn pins(&self) -> Option<&Arc<dyn PinStore>> {
        self.pins.as_ref()
    }

    /// The first-pin handler.
    pub fn first_pin(&self) -> Option<&Arc<dyn FirstPinHandler>> {
        self.first_pin.as_ref()
    }
}

impl fmt::Debug for ClientHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientHost")
            .field("http", &self.http.is_some())
            .field("tokens", &self.tokens.is_some())
            .field("elicitation", &self.elicitation.is_some())
            .field("pins", &self.pins.is_some())
            .field("first_pin", &self.first_pin.is_some())
            .finish()
    }
}
