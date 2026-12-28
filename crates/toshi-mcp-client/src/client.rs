//! The MCP client one server instance runs: the handshake, one request at a time under a deadline, and the four
//! requests it makes (`tools/list`, `resources/list`, `tools/call`, `resources/read`).
//!
//! **Handshake.** [`Client::open`] probes with `server/discover` on the modern version, [`MODERN`], and then every
//! request carries that version, the client's info and its capabilities in `_meta`. A server that refuses the
//! probe with `UnsupportedProtocolVersionError` (`-32022`) lists the versions it supports, and the client picks
//! one it also speaks. A server that refuses it any other way is a legacy one: it is opened with `initialize` on
//! the newest of [`LEGACY`], gets the version it negotiated, may keep a session, and is sent
//! `notifications/initialized`.
//!
//! **Deadlines.** A request waits until a fixed time on the [`Clock`]: a message the server sends meanwhile,
//! `notifications/progress` included, never moves it. When the time runs out, or the caller is cancelled, the client
//! sends `notifications/cancelled` for the request and gives it up; a late answer to it is dropped unread. A request
//! whose time is already up, or whose caller is already cancelled, is never sent.
//!
//! **Strictness.** A message that isn't JSON-RPC 2.0 fails the request it arrived during, with this crate's own
//! words for what was wrong. A request the server makes is answered: `ping` with `{}`, `elicitation/create`
//! during an active tool call or task via [`crate::elicitation`], and anything else with "method not found".

use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::elicitation::{BudgetVerdict, CallBudget, Outcome};
use crate::entry::Entry;
use crate::host::ClientHost;
use crate::jsonrpc::{self, Id, Message, RpcError};
use crate::names::quoted;
use crate::transport::{Clock, Received, Transport};

/// The protocol version the client speaks first.
pub const MODERN: &str = "2026-07-28";
/// The legacy versions it opens with `initialize`, newest first.
pub const LEGACY: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];
/// The longest a wait goes before the client checks for a cancel.
pub const POLL_MS: u64 = 250;
/// The most pages a list may take.
pub const MAX_PAGES: usize = 64;
/// Upper cap on the lifetime (`expiresAt`) of a server-initiated elicitation ask, in milliseconds.
pub const MAX_ELICITATION_TTL_MS: u64 = 300_000;
/// The `_meta` keys a modern request carries.
pub const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
/// See [`META_VERSION`].
pub const META_CLIENT: &str = "io.modelcontextprotocol/clientInfo";
/// See [`META_VERSION`].
pub const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const TASKS_EXTENSION: &str = "io.modelcontextprotocol/tasks";

/// Why a request didn't get its result.
#[derive(Clone, Debug, PartialEq)]
pub enum Failure {
    /// The deadline passed first.
    Timeout,
    /// The caller was cancelled first.
    Cancelled,
    /// The server answered with an error.
    Rpc(RpcError),
    /// The server broke the protocol, as this crate words it.
    Protocol(String),
    /// The transport closed, and why.
    Closed(String),
}

impl Failure {
    /// The failure in words: the server's own message only quoted, escaped and cut short.
    pub fn text(&self) -> String {
        match self {
            Failure::Timeout => "it timed out".to_string(),
            Failure::Cancelled => "it was cancelled".to_string(),
            Failure::Rpc(error) => format!(
                "the server answered error {}: {}",
                error.code,
                quoted(&error.message)
            ),
            Failure::Protocol(why) => why.clone(),
            Failure::Closed(why) => format!("the connection closed: {why}"),
        }
    }
}

/// The name and version the client introduces itself with (`clientInfo`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientInfo {
    /// The product's name.
    pub name: String,
    /// Its version.
    pub version: String,
}

impl Default for ClientInfo {
    /// This crate's own name and version.
    fn default() -> ClientInfo {
        ClientInfo {
            name: env!("CARGO_PKG_NAME").to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

impl ClientInfo {
    fn to_json(&self) -> Value {
        json!({ "name": self.name, "version": self.version })
    }
}

/// One open connection to a server, past its handshake.
///
/// **One principal.** A client keeps the server's `Mcp-Session-Id` and the OAuth bearer token its transport found, and
/// sends both on every later call; [`Client::set_host`] changes neither. An embedder that serves distinct users or
/// principals must open a separate `Client` for each.
pub struct Client {
    transport: Box<dyn Transport>,
    clock: Arc<dyn Clock>,
    info: ClientInfo,
    /// The calling call's host, set before each request: an instance outlives the call that opened it, so a
    /// shared server's fetch must go through the host of the call making it, not the one that first opened it.
    host: Option<ClientHost>,
    server_name: String,
    elicitation_budget: Option<CallBudget>,
    last_call_elicited: bool,
    reconnected: bool,
    /// Why the client was retired: nothing is sent from then on.
    closed: Option<String>,
    /// Receipt key and raw digests for the catalog this legacy instance started with.
    renewal_pin: Option<(String, Value)>,
    next_id: i64,
    version: String,
    modern: bool,
    capabilities: Value,
    instructions: String,
    list_changed: bool,
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| Some(v.as_str()?.to_string()))
        .collect()
}

fn server_supports_tasks(capabilities: &Value) -> bool {
    capabilities["extensions"][TASKS_EXTENSION].is_object() || capabilities["tasks"].is_object()
}

/// RAII guard ensuring `elicitation_budget` is always disarmed when active tool execution exits.
struct ElicitationGuard<'a>(&'a mut Client);

impl Drop for ElicitationGuard<'_> {
    fn drop(&mut self) {
        self.0.elicitation_budget = None;
    }
}

impl Client {
    /// Open a client over `transport`: probe, negotiate and, for a legacy server, initialize, all before
    /// `deadline` on `clock` and while `cancelled` says no.
    pub fn open(
        transport: Box<dyn Transport>,
        clock: Arc<dyn Clock>,
        deadline: u64,
        cancelled: &dyn Fn() -> bool,
        host: Option<&ClientHost>,
    ) -> Result<Client, Failure> {
        Self::open_for_server("", transport, clock, deadline, cancelled, host)
    }

    /// Open a client for named server `server_name` over `transport` (so server-initiated elicitation
    /// prompts are unambiguously tagged with the originating server id).
    pub fn open_for_server(
        server_name: &str,
        transport: Box<dyn Transport>,
        clock: Arc<dyn Clock>,
        deadline: u64,
        cancelled: &dyn Fn() -> bool,
        host: Option<&ClientHost>,
    ) -> Result<Client, Failure> {
        let info = ClientInfo::default();
        Self::open_as(
            info,
            server_name,
            transport,
            clock,
            deadline,
            cancelled,
            host,
        )
    }

    /// [`Client::open_for_server`], introduced to the server as `info`.
    pub fn open_as(
        info: ClientInfo,
        server_name: &str,
        transport: Box<dyn Transport>,
        clock: Arc<dyn Clock>,
        deadline: u64,
        cancelled: &dyn Fn() -> bool,
        host: Option<&ClientHost>,
    ) -> Result<Client, Failure> {
        let mut client = Client {
            transport,
            clock,
            info,
            host: host.cloned(),
            server_name: server_name.to_string(),
            elicitation_budget: None,
            last_call_elicited: false,
            reconnected: false,
            closed: None,
            renewal_pin: None,
            next_id: 0,
            version: MODERN.to_string(),
            modern: true,
            capabilities: Value::Null,
            instructions: String::new(),
            list_changed: false,
        };
        match client.handshake(deadline, cancelled) {
            Ok(()) => Ok(client),
            Err(failure) => {
                // A handshake that failed leaves nothing open: an HTTP fetch still waiting is stopped.
                client.close(host);
                Err(failure)
            }
        }
    }

    fn handshake(&mut self, deadline: u64, cancelled: &dyn Fn() -> bool) -> Result<(), Failure> {
        let (discovered, supported) =
            match self.request("server/discover", json!({}), deadline, cancelled) {
                Ok(result) => {
                    let mut supported = strings(result.get("supportedVersions"));
                    if supported.is_empty() {
                        // A server that answers the probe and lists nothing speaks the version it was probed on.
                        supported.push(MODERN.to_string());
                    }
                    (Some(result), supported)
                }
                Err(Failure::Rpc(error)) if error.code == jsonrpc::UNSUPPORTED_VERSION => (
                    None,
                    strings(error.data.as_ref().and_then(|data| data.get("supported"))),
                ),
                Err(Failure::Rpc(_)) => (None, vec![LEGACY[0].to_string()]),
                Err(other) => return Err(other),
            };
        if let Some(result) = discovered
            && supported.iter().any(|v| v == MODERN)
        {
            self.capabilities = result.get("capabilities").cloned().unwrap_or(Value::Null);
            self.instructions = result
                .get("instructions")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            return Ok(());
        }
        match LEGACY.iter().find(|v| supported.iter().any(|s| s == *v)) {
            Some(version) => self.initialize(version, deadline, cancelled),
            None => Err(Failure::Protocol(format!(
                "the server speaks none of the protocol versions this client does ({MODERN}, {})",
                LEGACY.join(", ")
            ))),
        }
    }

    fn initialize(
        &mut self,
        version: &str,
        deadline: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), Failure> {
        self.modern = false;
        self.transport.set_version(None, true);
        let params = json!({
            "protocolVersion": version,
            "capabilities": self.client_capabilities(false),
            "clientInfo": self.info.to_json()
        });
        let result = self.request("initialize", params, deadline, cancelled)?;
        let chosen = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !LEGACY.contains(&chosen) {
            return Err(Failure::Protocol(format!(
                "the server chose protocol version {}, which this client doesn't speak",
                quoted(chosen)
            )));
        }
        self.version = chosen.to_string();
        self.transport.set_version(Some(chosen), true);
        self.capabilities = result.get("capabilities").cloned().unwrap_or(Value::Null);
        self.instructions = result
            .get("instructions")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        self.send(&jsonrpc::notification(
            "notifications/initialized",
            Value::Null,
        ))
        .map_err(Failure::Closed)
    }

    /// The protocol version in use.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Whether the server was opened with `initialize`.
    pub fn is_legacy(&self) -> bool {
        !self.modern
    }

    /// The server's capabilities, as it declared them.
    pub fn capabilities(&self) -> &Value {
        &self.capabilities
    }

    /// The server's instructions, as it gave them: untrusted text.
    pub fn instructions(&self) -> &str {
        &self.instructions
    }

    /// Whether the server said its tool list changed since this was last asked, and clear it.
    pub fn take_list_changed(&mut self) -> bool {
        std::mem::take(&mut self.list_changed)
    }

    /// Whether the last `call_tool` handled an interactive elicitation request, and clear it.
    pub fn take_elicited(&mut self) -> bool {
        std::mem::take(&mut self.last_call_elicited)
    }

    /// Whether the client re-initialized its session (e.g. after HTTP 404 expiry), and clear it.
    pub fn take_reconnected(&mut self) -> bool {
        std::mem::take(&mut self.reconnected)
    }

    /// Point later sends at `host`, the calling call's own.
    pub fn set_host(&mut self, host: Option<&ClientHost>) {
        self.host = host.cloned();
    }

    fn client_capabilities(&self, include_tasks: bool) -> Value {
        let mut caps = Map::new();
        if include_tasks && server_supports_tasks(&self.capabilities) {
            caps.insert("extensions".to_string(), json!({ (TASKS_EXTENSION): {} }));
        }
        if self
            .host
            .as_ref()
            .is_some_and(|host| host.elicitation().is_some())
        {
            caps.insert("elicitation".to_string(), crate::elicitation::capability());
        }
        Value::Object(caps)
    }

    /// One message to the transport, under the calling call's host; none once the client is retired.
    fn send(&mut self, message: &Value) -> Result<(), String> {
        if let Some(why) = &self.closed {
            return Err(why.clone());
        }
        self.transport.send(message, self.host.as_ref())
    }

    fn with_meta(&self, params: Value) -> Value {
        if !self.modern {
            return params;
        }
        let mut params = match params {
            Value::Object(params) => params,
            _ => Map::new(),
        };
        let meta = params.entry("_meta").or_insert_with(|| json!({}));
        if let Value::Object(meta) = meta {
            meta.insert(META_VERSION.to_string(), json!(MODERN));
            meta.insert(META_CLIENT.to_string(), self.info.to_json());
            meta.insert(
                META_CAPABILITIES.to_string(),
                self.client_capabilities(true),
            );
        }
        Value::Object(params)
    }

    /// Tell the server request `id` is cancelled, stop reading its answer, and wait until the notice is taken. The
    /// call that gave up is still in flight then, and a host may admit that call's requests only until it answers: a
    /// notice still on its way when the call answers would be refused and never reach the server.
    fn give_up(&mut self, id: i64, reason: &str) {
        let params = json!({ "requestId": id, "reason": reason });
        let _ = self.send(&jsonrpc::notification("notifications/cancelled", params));
        self.transport.abandon(id);
        self.transport.flush();
    }

    fn answer(
        &mut self,
        request_id: i64,
        id: &Id,
        method: &str,
        params: &Value,
        deadline: u64,
    ) -> Result<(), Failure> {
        let answer = if method == "ping" {
            jsonrpc::result(id, json!({}))
        } else if method == crate::elicitation::METHOD {
            let Some(budget) = self.elicitation_budget.as_mut() else {
                let err = jsonrpc::error(
                    id,
                    jsonrpc::INVALID_REQUEST,
                    "elicitation/create is only allowed during an active tool call or task",
                );
                return self.send(&err).map_err(Failure::Closed);
            };
            let remaining_ms = deadline.saturating_sub(self.clock.now_ms());
            if remaining_ms == 0 {
                self.give_up(request_id, "timed out");
                return Err(Failure::Timeout);
            }
            match budget.record_attempt() {
                BudgetVerdict::AbortCall => {
                    let err = jsonrpc::error(
                        id,
                        jsonrpc::INVALID_REQUEST,
                        "elicitation limit exceeded for this tool call",
                    );
                    let _ = self.send(&err);
                    self.give_up(request_id, "elicitation limit exceeded");
                    return Err(Failure::Protocol(
                        "the server exceeded the elicitation request limit".to_string(),
                    ));
                }
                BudgetVerdict::LimitExceeded => jsonrpc::error(
                    id,
                    jsonrpc::INVALID_REQUEST,
                    "elicitation limit exceeded for this tool call",
                ),
                BudgetVerdict::Allow => {
                    self.last_call_elicited = true;
                    let ttl_ms = remaining_ms.min(MAX_ELICITATION_TTL_MS);
                    let handler = self.host.as_ref().and_then(ClientHost::elicitation);
                    match crate::elicitation::handle(
                        handler.map(Arc::as_ref),
                        &self.server_name,
                        params,
                        ttl_ms,
                    ) {
                        Outcome::Result(result) => jsonrpc::result(id, result),
                        Outcome::InvalidParams(message) => {
                            jsonrpc::error(id, jsonrpc::INVALID_PARAMS, &message)
                        }
                    }
                }
            }
        } else {
            jsonrpc::error(id, jsonrpc::METHOD_NOT_FOUND, "method not found")
        };
        self.send(&answer).map_err(Failure::Closed)
    }

    /// Remember the raw catalog `entry`'s session was approved with: its `tools` as listed, and the
    /// [`resources_hash`](crate::pin::resources_hash) of its raw resources. A legacy session that expires replays the
    /// interrupted call only onto a replacement that lists exactly these; without it, never.
    pub fn bind_renewal_pin(&mut self, entry: &Entry, tools: &[Value], resources: &str) {
        if self.is_legacy() {
            self.renewal_pin = Some((
                crate::first_pin::receipt_key(entry),
                crate::first_pin::receipt(tools, resources),
            ));
        }
    }

    /// Never replay arguments on a replacement session just because initialize succeeded.
    /// Both the original session and the current durable receipt must match the new lists.
    fn renew(&mut self, deadline: u64, cancelled: &dyn Fn() -> bool) -> Result<(), Failure> {
        self.reconnected = true;
        let version = self.version.clone();
        self.initialize(&version, deadline, cancelled)?;
        let tools = self.list_tools(deadline, cancelled)?;
        let resources = self.list_resources(deadline, cancelled)?;
        let fresh = crate::first_pin::receipt(&tools, &crate::pin::resources_hash(&resources));
        if let (Some((key, original)), Some(host)) = (&self.renewal_pin, &self.host)
            && original == &fresh
            && crate::first_pin::renewal_matches(host, key, &fresh)
        {
            return Ok(());
        }
        Err(Failure::Protocol(
            "renewed session does not match the approved catalog pin".into(),
        ))
    }

    /// Close the transport for good after a renewal that failed with `failure`: it may hold a replacement session
    /// nobody approved, which no later request may reach.
    fn retire(&mut self, failure: Failure) -> Failure {
        let why = failure.text();
        self.transport.close(self.host.as_ref());
        self.closed = Some(why.clone());
        Failure::Closed(why)
    }

    /// Send request `method` with `params` and wait for its answer until `deadline`.
    ///
    /// On HTTP 404 session expiry ([`crate::http::SESSION_EXPIRED`]) for a legacy sessioned server,
    /// re-initialize, re-verify the pin and retry once. Never mix list pages across sessions. When that fails the client
    /// is retired: this and every later request is [`Failure::Closed`], and the embedder opens another.
    pub fn request(
        &mut self,
        method: &str,
        params: Value,
        deadline: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Value, Failure> {
        match self.request_once(method, params.clone(), deadline, cancelled) {
            Err(Failure::Rpc(err))
                if err.code == crate::http::SESSION_EXPIRED
                    && !self.modern
                    && method != "initialize" =>
            {
                if !matches!(method, "tools/call" | "resources/read") {
                    return Err(Failure::Closed("session expired during discovery".into()));
                }
                // A failed renewal must retire the instance, not leave an unverified session
                // for the next call. Elicitation is not armed during the new handshake.
                let budget = self.elicitation_budget.take();
                if let Err(failure) = self.renew(deadline, cancelled) {
                    return Err(self.retire(failure));
                }
                self.elicitation_budget = budget;
                match self.request_once(method, params, deadline, cancelled) {
                    Err(Failure::Rpc(err)) if err.code == crate::http::SESSION_EXPIRED => {
                        Err(Failure::Closed("replacement session expired".into()))
                    }
                    result => result,
                }
            }
            other => other,
        }
    }

    fn request_once(
        &mut self,
        method: &str,
        params: Value,
        deadline: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Value, Failure> {
        if let Some(why) = &self.closed {
            return Err(Failure::Closed(why.clone()));
        }
        // Checked before the send: a tool that changes something must not run for a call that is already over.
        if cancelled() {
            return Err(Failure::Cancelled);
        }
        if self.clock.now_ms() >= deadline {
            return Err(Failure::Timeout);
        }
        self.next_id += 1;
        let id = self.next_id;
        let message = jsonrpc::request(id, method, self.with_meta(params));
        self.send(&message).map_err(Failure::Closed)?;
        loop {
            if cancelled() {
                self.give_up(id, "cancelled");
                return Err(Failure::Cancelled);
            }
            let now = self.clock.now_ms();
            if now >= deadline {
                self.give_up(id, "timed out");
                return Err(Failure::Timeout);
            }
            let message = match self
                .transport
                .receive(deadline.min(now.saturating_add(POLL_MS)))
            {
                Received::Timeout => continue,
                Received::Closed(why) => return Err(Failure::Closed(why)),
                Received::Unreadable(why) => {
                    self.give_up(id, "malformed message");
                    return Err(Failure::Protocol(format!("the server sent {why}")));
                }
                Received::Message(message) => message,
            };
            match jsonrpc::parse(&message) {
                Err(why) => {
                    self.give_up(id, "malformed message");
                    return Err(Failure::Protocol(format!("the server sent {why}")));
                }
                Ok(Message::Response {
                    id: Id::Number(answered),
                    outcome,
                }) if answered == id => {
                    return outcome.map_err(Failure::Rpc);
                }
                // A late answer to a request already given up, or one this client never sent.
                Ok(Message::Response { .. }) => {}
                Ok(Message::Request {
                    id: asked,
                    method,
                    params,
                }) => {
                    if cancelled() {
                        self.give_up(id, "cancelled");
                        return Err(Failure::Cancelled);
                    }
                    self.answer(id, &asked, &method, &params, deadline)?;
                }
                Ok(Message::Notification { method, .. }) => {
                    if method == "notifications/tools/list_changed" {
                        self.list_changed = true;
                    }
                }
            }
        }
    }

    fn list(
        &mut self,
        method: &str,
        key: &str,
        deadline: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<Value>, Failure> {
        let mut items = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let params = cursor
                .as_ref()
                .map_or_else(|| json!({}), |cursor| json!({ "cursor": cursor }));
            let page = self.request(method, params, deadline, cancelled)?;
            let Some(list) = page.get(key).and_then(Value::as_array) else {
                return Err(Failure::Protocol(format!(
                    "the server answered {method} without a {key} list"
                )));
            };
            items.extend(list.iter().cloned());
            match page.get("nextCursor").and_then(Value::as_str) {
                Some(next) if !next.is_empty() && cursor.as_deref() != Some(next) => {
                    cursor = Some(next.to_string())
                }
                _ => return Ok(items),
            }
        }
        Err(Failure::Protocol(format!(
            "the server's {method} went on past {MAX_PAGES} pages"
        )))
    }

    /// Every tool the server lists, as it gives them; none when it declares no `tools` capability.
    pub fn list_tools(
        &mut self,
        deadline: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<Value>, Failure> {
        if self.capabilities.get("tools").is_none() {
            return Ok(Vec::new());
        }
        self.list("tools/list", "tools", deadline, cancelled)
    }

    /// Every resource the server lists; none when it declares no `resources` capability.
    pub fn list_resources(
        &mut self,
        deadline: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<Value>, Failure> {
        if self.capabilities.get("resources").is_none() {
            return Ok(Vec::new());
        }
        self.list("resources/list", "resources", deadline, cancelled)
    }

    pub(crate) fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Disarm server-initiated elicitation immediately (e.g. before sending `tasks/cancel`).
    pub(crate) fn disarm_elicitation(&mut self) {
        self.elicitation_budget = None;
    }

    /// Call tool `name` with `arguments`, resolving a modern task to its final tool result.
    pub fn call_tool(
        &mut self,
        name: &str,
        arguments: Value,
        deadline: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Value, Failure> {
        self.last_call_elicited = false;
        self.elicitation_budget = Some(CallBudget::default());
        let guard = ElicitationGuard(self);
        let answer = guard.0.request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
            deadline,
            cancelled,
        )?;
        if guard.0.modern
            && let Some(task) = crate::tasks::extract_task(&answer)
        {
            return crate::tasks::await_task(guard.0, task, deadline, cancelled);
        }
        Ok(answer)
    }

    /// Read resource `uri`; the result as the server gave it.
    pub fn read_resource(
        &mut self,
        uri: &str,
        deadline: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Value, Failure> {
        self.request("resources/read", json!({ "uri": uri }), deadline, cancelled)
    }

    /// Close the connection under `host`, the closing call's own, `None` when the program stops.
    pub fn close(&mut self, host: Option<&ClientHost>) {
        self.transport.close(host);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::McpError;
    use crate::first_pin::{PinStore, StoredPin};
    use crate::transport::SystemClock;
    use std::collections::VecDeque;

    struct ScriptedTransport {
        sent: Vec<String>,
        replies: VecDeque<Received>,
    }

    impl ScriptedTransport {
        fn new(replies: Vec<Value>) -> Self {
            Self {
                sent: Vec::new(),
                replies: replies.into_iter().map(Received::Message).collect(),
            }
        }
    }

    impl Transport for ScriptedTransport {
        fn send(&mut self, message: &Value, _host: Option<&ClientHost>) -> Result<(), String> {
            if let Some(m) = message.get("method").and_then(Value::as_str) {
                self.sent.push(m.to_owned());
            }
            Ok(())
        }

        fn receive(&mut self, _until_ms: u64) -> Received {
            self.replies.pop_front().unwrap_or(Received::Timeout)
        }
    }

    /// A store holding one approved receipt, which nothing may write.
    struct OnePin(Value);

    impl PinStore for OnePin {
        fn get(&self, _key: &str) -> Result<Option<StoredPin>, McpError> {
            Ok(Some(StoredPin {
                value: self.0.clone(),
                version: 1,
            }))
        }

        fn put(&self, _: &str, _: &Value, _: Option<i64>) -> Result<(), McpError> {
            panic!("a renewal never writes a pin")
        }
    }

    #[test]
    fn legacy_session_expired_404_reinitializes_and_retries_once() {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::default());
        let tools = [json!({"name":"echo"})];
        let resources = crate::pin::resources_hash(&[]);
        let mut receipt = crate::first_pin::receipt(&tools, &resources);
        receipt["approval"] = json!("explicit");
        let host = ClientHost::new().with_pins(Arc::new(OnePin(receipt)));
        let transport = ScriptedTransport::new(vec![
            // 1. server/discover -> method not found -> falls back to legacy initialize
            json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "not found"}}),
            // 2. initialize (id 2) succeeds
            json!({"jsonrpc": "2.0", "id": 2, "result": {"protocolVersion": "2025-11-25", "capabilities": {}}}),
            // 3. tools/call (id 3) gets HTTP 404 session expired (-32004)
            json!({"jsonrpc": "2.0", "id": 3, "error": {"code": crate::http::SESSION_EXPIRED, "message": "HTTP 404 (session expired)"}}),
            // The replacement session must list the pinned tool before the retry.
            json!({"jsonrpc": "2.0", "id": 4, "result": {"protocolVersion": "2025-11-25", "capabilities": {"tools":{}}}}),
            json!({"jsonrpc": "2.0", "id": 5, "result": {"tools": tools}}),
            json!({"jsonrpc": "2.0", "id": 6, "result": {"content": []}}),
        ]);
        let mut client = Client::open(Box::new(transport), clock, 60_000, &|| false, Some(&host))
            .expect("opened legacy client");
        let entry = Entry::new(
            "web",
            &json!({"url":"https://example.test/mcp", "transport":"shttp"}),
            crate::entry::Origin::Config,
            "",
        )
        .unwrap();
        client.bind_renewal_pin(&entry, &tools, &resources);
        let result = client
            .call_tool("echo", json!({}), 60_000, &|| false)
            .expect("retried call succeeded");
        assert_eq!(result, json!({"content": []}));
    }
}
