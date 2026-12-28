//! Streamable HTTP (`shttp`) over the host's [`HttpBackend`].
//!
//! Each message the client sends is one POST to the entry's `url`, read on a thread of its own: a JSON answer is one
//! message, an event stream (`text/event-stream`) is one message per `data` event, and a `202` carries none. Every
//! message the server sends comes back through one bounded queue, which [`Transport::receive`] waits on: a stream that
//! leaves more than [`MAX_QUEUED_MESSAGES`] or [`MAX_QUEUED_BYTES`] unread fails, and one is read no further than the
//! response to its own request. Secrets are hidden in the bytes read and again in the decoded message, so a JSON escape
//! doesn't carry one past the redactor. Every request
//! carries `MCP-Protocol-Version` once a version is set, and a legacy server's `Mcp-Session-Id` once it gave one, which
//! [`Transport::close`] ends with a DELETE under the closing call's host, waited on for up to [`CLOSE_MS`] before the
//! close returns. An answer that isn't 2xx and holds no JSON-RPC message becomes an error
//! answer to the request it was for, so a probe a legacy server refuses with `400` reads as a refusal.
//!
//! The fetches run side by side, so a request's open stream never holds back what comes after it. A message that
//! isn't a request (a notification, or the client's answer to a server's request) is the exception: the next message
//! waits until its fetch is answered, for up to [`NOTICE_MS`], so a server reads `notifications/initialized` before
//! the first request that follows it.
//!
//! A request the client gives up on, at its deadline or its cancel, has its fetch stopped ([`Transport::abandon`]),
//! so a server that never answers holds no connection past the request's timeout; the stopped fetch's end is never
//! read as the transport closing. Its `notifications/cancelled` is waited on as a notice is, but before the call that
//! gave up answers ([`Transport::flush`]): a host may refuse that call's requests once it has.
//!
//! Every POST names its JSON-RPC method in `Mcp-Method`, and a `tools/call` or `prompts/get` its `params.name` in
//! `Mcp-Name`, each only when it is safe header text; an entry's own headers can't set either.
//!
//! A `401` runs OAuth 2.1 discovery ([`crate::oauth21_flow`]) when the entry has `oauth` or the server answers a
//! Bearer challenge: a token it finds is bound to the server's origin, hidden by the redactor from then on, and the
//! request is sent again once. A second `401` is the answer, its challenge redacted; a failed discovery or a missing
//! token is an `unauthenticated` error naming where to sign in. A request given up on during discovery binds no
//! token and is not sent again.
//!
//! The fetch is the host's: a server's URL is the user's config, so the backend's own address rules decide each one. A
//! refusal closes the transport with its reason.

use std::collections::VecDeque;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use serde_json::{Value, json};

use crate::backend::{HttpBackend, HttpChunk, HttpRequest};
use crate::cancel::CancelToken;
use crate::client::MODERN;
use crate::entry::Entry;
use crate::error::McpError;
use crate::host::ClientHost;
use crate::oauth21::{
    OAuthConfig, OAuthError, WwwAuthenticateChallenge, parse_url, parse_www_authenticate,
};
use crate::oauth21_flow::{self, BoundToken};
use crate::redactor::SecretRedactor;
use crate::transport::{Clock, Received, Transport};

/// JSON-RPC error code emitted when a server returns HTTP 404 for an active `Mcp-Session-Id`,
/// signalling the client to discard the expired session, re-`initialize`, and retry once.
pub const SESSION_EXPIRED: i64 = -32004;

/// The most one answer's body may hold, in bytes.
#[cfg(not(test))]
pub const MAX_BODY: usize = 16 << 20;
/// The same bound under test: 1 KiB, so the tests below reach the cap without allocating 16 MiB in a debug build.
#[cfg(test)]
pub const MAX_BODY: usize = 1 << 10;
/// The most messages the server may leave unread before the stream that sends one more fails.
pub const MAX_QUEUED_MESSAGES: usize = 512;
/// The most bytes of event stream messages the same queue holds, as they were on the wire.
pub const MAX_QUEUED_BYTES: usize = 2 * MAX_BODY;
/// The header that names the protocol version.
pub const VERSION_HEADER: &str = "MCP-Protocol-Version";
/// The header that names a legacy server's session.
pub const SESSION_HEADER: &str = "Mcp-Session-Id";
/// The header that names a POST's JSON-RPC method.
pub const METHOD_HEADER: &str = "Mcp-Method";
/// The header that names the tool a `tools/call` or the prompt a `prompts/get` is for.
pub const NAME_HEADER: &str = "Mcp-Name";
/// The longest value `Mcp-Method` or `Mcp-Name` carries, in bytes.
pub const MAX_ROUTING_HEADER: usize = 256;
/// The longest the next message waits for a notification's or an answer's fetch to be answered, in milliseconds.
pub const NOTICE_MS: u64 = 2_000;
/// The longest a close waits for a legacy session's DELETE to be answered, in milliseconds; then it stops the fetch.
pub const CLOSE_MS: u64 = 2_000;
const MAX_FETCH_THREADS: usize = 8;
const MAX_QUEUED_FETCHES: usize = 64;
type FetchWork = Box<dyn FnOnce() + Send + 'static>;

/// Per-transport bounded thread pool capping OS threads under MCP fetch bursts.
struct PoolState {
    queue: VecDeque<FetchWork>,
    threads: usize,
    idle: usize,
    closed: bool,
}
struct FetchPool(Arc<(Mutex<PoolState>, Condvar)>);

impl FetchPool {
    fn new() -> Self {
        Self(Arc::new((
            Mutex::new(PoolState {
                queue: VecDeque::new(),
                threads: 0,
                idle: 0,
                closed: false,
            }),
            Condvar::new(),
        )))
    }
    fn execute(&mut self, work: FetchWork) -> Result<(), String> {
        let (mtx, cvar) = &*self.0;
        let mut s = lock(mtx);
        if s.queue.len() >= MAX_QUEUED_FETCHES {
            return Err("the fetch queue is full".into());
        }
        s.queue.push_back(work);
        if s.queue.len() > s.idle && s.threads < MAX_FETCH_THREADS {
            let shared = Arc::clone(&self.0);
            match std::thread::Builder::new()
                .name("mcp fetch".into())
                .spawn(move || {
                    loop {
                        let task = {
                            let mut s = lock(&shared.0);
                            loop {
                                if let Some(work) = s.queue.pop_front() {
                                    break Some(work);
                                }
                                if s.closed {
                                    break None;
                                }
                                s.idle += 1;
                                s = shared.1.wait(s).unwrap_or_else(PoisonError::into_inner);
                                s.idle -= 1;
                            }
                        };
                        match task {
                            Some(work) => work(),
                            None => break,
                        }
                    }
                }) {
                Ok(_) => s.threads += 1,
                Err(e) if s.threads == 0 => {
                    let _ = s.queue.pop_back();
                    return Err(format!("the fetch thread didn't start: {e}"));
                }
                Err(_) => {}
            }
        }
        cvar.notify_one();
        Ok(())
    }
}

impl Drop for FetchPool {
    fn drop(&mut self) {
        lock(&self.0.0).closed = true;
        self.0.1.notify_all();
    }
}

/// Where the fetch threads leave what the server sent until [`Transport::receive`] takes it. It never makes a fetch
/// wait, and holds at most [`MAX_QUEUED_MESSAGES`] and [`MAX_QUEUED_BYTES`].
#[derive(Clone)]
struct Inbox {
    /// Each message, with the bytes it counts for.
    sender: SyncSender<(Received, usize)>,
    /// The bytes the queued messages count for.
    bytes: Arc<Mutex<usize>>,
    /// Why a fetch's outcome was lost to a full queue: the transport reads as closed once the queue is empty.
    lost: Arc<Mutex<Option<String>>>,
}

impl Inbox {
    fn new() -> (Inbox, Receiver<(Received, usize)>) {
        let (sender, receiver) = mpsc::sync_channel(MAX_QUEUED_MESSAGES);
        let inbox = Inbox {
            sender,
            bytes: Arc::default(),
            lost: Arc::default(),
        };
        (inbox, receiver)
    }

    /// Queue `received`, which counts for `size` bytes, or say why it doesn't fit.
    fn push(&self, received: Received, size: usize) -> Result<(), String> {
        let full = || {
            format!(
                "more than {MAX_QUEUED_MESSAGES} messages or {MAX_QUEUED_BYTES} bytes left unread"
            )
        };
        let mut held = lock(&self.bytes);
        if *held + size > MAX_QUEUED_BYTES {
            return Err(full());
        }
        self.sender.try_send((received, size)).map_err(|_| full())?;
        *held += size;
        Ok(())
    }

    /// Queue a fetch's outcome. There is one per fetch, its body already capped, so it counts for no bytes; one that
    /// doesn't fit is never dropped in silence.
    fn finish(&self, outcome: Received) {
        if let Err(why) = self.push(outcome, 0) {
            lock(&self.lost).get_or_insert(format!("the fetch failed: {why}"));
        }
    }
}

/// One server over streamable HTTP.
///
/// **One principal.** A transport keeps the server's `Mcp-Session-Id` and the OAuth bearer token a `401` found, and
/// sends both on every later request, whichever [`ClientHost`] that request runs under. An embedder that serves
/// distinct users or principals must give each its own transport.
pub struct HttpTransport {
    /// The host the last send ran under, the calling call's own: each send replaces it. A close outside every call
    /// sends a legacy session's DELETE through its detached backend ([`HttpBackend::detached`]).
    host: Option<ClientHost>,
    url: String,
    headers: Vec<(String, String)>,
    version: Option<String>,
    sessions: bool,
    session: Arc<Mutex<Option<String>>>,
    inbox: Inbox,
    receiver: Receiver<(Received, usize)>,
    clock: Arc<dyn Clock>,
    /// The fetches still reading: the id of the request each carries (none for a notification or an answer), the
    /// token that stops it, and whether its thread ended.
    fetches: Vec<(Option<Value>, CancelToken, Arc<AtomicBool>)>,
    /// Ends when the last notification's or answer's fetch is answered: its head came, or its thread ended.
    noticed: Option<Receiver<()>>,
    /// The entry's own secrets (headers, env, OAuth client secret), which every redactor hides.
    base_secrets: Vec<String>,
    /// The entry's OAuth 2.1 client config, when it has one.
    oauth: Option<OAuthConfig>,
    /// The bearer token a `401` found, and the redactor that hides it with the entry's own secrets.
    oauth_state: Arc<Mutex<OAuthState>>,
    pool: FetchPool,
}

/// The transport's OAuth 2.1 state, shared with its fetch threads.
struct OAuthState {
    /// The bearer token, sent only to its origin.
    bound: Option<BoundToken>,
    /// The encoded-variant redactor over the entry's secrets and the bound token.
    redactor: SecretRedactor,
}

fn reserved(name: &str) -> bool {
    [
        VERSION_HEADER,
        SESSION_HEADER,
        METHOD_HEADER,
        NAME_HEADER,
        "content-type",
        "accept",
    ]
    .iter()
    .any(|ours| ours.eq_ignore_ascii_case(name))
}

/// The `Mcp-Method` and `Mcp-Name` headers `message` carries: its `method` when it is a non-empty visible-ASCII
/// token, and for a `tools/call` or `prompts/get` its `params.name` when it is printable ASCII without surrounding
/// spaces. Each is at most [`MAX_ROUTING_HEADER`] bytes; a value that isn't is left out, never altered.
pub fn routing_headers(message: &Value) -> Vec<(&'static str, String)> {
    let fits = |text: &&str| !text.is_empty() && text.len() <= MAX_ROUTING_HEADER;
    let Some(method) = message
        .get("method")
        .and_then(Value::as_str)
        .filter(|m| fits(m) && m.bytes().all(|b| b.is_ascii_graphic()))
    else {
        return Vec::new();
    };
    let mut headers = vec![(METHOD_HEADER, method.to_owned())];
    if matches!(method, "tools/call" | "prompts/get")
        && let Some(name) = message
            .pointer("/params/name")
            .and_then(Value::as_str)
            .filter(|n| fits(n) && *n == n.trim() && n.bytes().all(|b| (0x20..=0x7e).contains(&b)))
    {
        headers.push((NAME_HEADER, name.to_owned()));
    }
    headers
}

/// Sets `request`'s `Authorization` to `bound`'s bearer token, in place of any the entry set, when the request goes
/// to the origin the token is bound to; any other request is left as it is.
fn authorize(request: &mut HttpRequest, bound: Option<&BoundToken>) {
    let Some(bound) = bound else {
        return;
    };
    if parse_url(&request.url)
        .map(|url| url.origin())
        .ok()
        .as_deref()
        != Some(bound.origin.as_str())
    {
        return;
    }
    request
        .headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
    request.headers.push((
        "Authorization".to_string(),
        format!("Bearer {}", bound.token),
    ));
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(each, _)| each.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl HttpTransport {
    /// A transport to `entry`'s `url`, sending its `headers` (except the six this transport sets itself), whose
    /// waits run on `clock`. It starts on the modern protocol version, and takes its host on each send.
    pub fn new(entry: &Entry, clock: Arc<dyn Clock>) -> HttpTransport {
        let (inbox, receiver) = Inbox::new();
        let headers = entry
            .config
            .headers
            .iter()
            .filter(|(name, _)| !reserved(name))
            .map(|(n, v)| (n.clone(), v.clone()))
            .collect();
        let base_secrets = entry.active_secrets();
        let redactor = SecretRedactor::from_secrets(base_secrets.clone());
        HttpTransport {
            host: None,
            url: entry.config.url.clone(),
            headers,
            version: Some(MODERN.to_string()),
            sessions: false,
            session: Arc::new(Mutex::new(None)),
            inbox,
            receiver,
            clock,
            fetches: Vec::new(),
            noticed: None,
            base_secrets,
            oauth: entry.config.oauth.clone(),
            oauth_state: Arc::new(Mutex::new(OAuthState {
                bound: None,
                redactor,
            })),
            pool: FetchPool::new(),
        }
    }

    /// A `method` request to the entry's URL with `body`: the entry's headers, then the transport's own, the
    /// routing headers of `message` when it is one, and the bound bearer token for its origin.
    fn request(&self, method: &str, body: Vec<u8>, message: Option<&Value>) -> HttpRequest {
        let mut headers = self.headers.clone();
        let mut add = |name: &str, value: &str| {
            headers.push((name.to_string(), value.to_string()));
        };
        if !body.is_empty() {
            add("Content-Type", "application/json");
            add("Accept", "application/json, text/event-stream");
        }
        if let Some(version) = &self.version {
            add(VERSION_HEADER, version);
        }
        if self.sessions
            && let Some(session) = lock(&self.session).as_deref()
        {
            add(SESSION_HEADER, session);
        }
        for (name, value) in message.map(routing_headers).unwrap_or_default() {
            add(name, &value);
        }
        let mut request = HttpRequest {
            method: method.to_string(),
            url: self.url.clone(),
            headers,
            body,
            timeout: None,
        };
        authorize(&mut request, lock(&self.oauth_state).bound.as_ref());
        request
    }
}

/// Splits an event stream into its `data` payloads. It works on bytes, so a character split across two chunks
/// stays whole, and reads `\r\n`, `\r` and `\n` as line ends, a `\r\n` split across two chunks included.
#[derive(Default)]
struct Events {
    /// The bytes read but not yet given out: the event being read starts at `start`.
    pending: Vec<u8>,
    /// Where the `\n\n` scan starts next: every byte before it has been checked as the start of a delimiter, so
    /// a chunk is scanned once, not from the beginning each time.
    scan: usize,
    /// The first byte of the event being read; everything before it is a payload already given out.
    start: usize,
    /// The last byte was a `\r`: a `\n` right after it ends the same line.
    cr: bool,
}

impl Events {
    /// The payloads of the events `bytes` completes, or why the stream failed: one event past [`MAX_BODY`] bytes,
    /// which nothing bounds otherwise, since a server may never end it. The cap holds per event: each one `bytes`
    /// ends is checked on its own, and so is the one still open after them, so one chunk may end an event just under
    /// the cap and carry the next.
    fn push(&mut self, bytes: &[u8]) -> Result<Vec<String>, String> {
        for &byte in bytes {
            if std::mem::take(&mut self.cr) && byte == b'\n' {
                continue;
            }
            if byte == b'\r' {
                self.cr = true;
                self.pending.push(b'\n');
            } else {
                self.pending.push(byte);
            }
        }
        let mut payloads = Vec::new();
        loop {
            let from = self.scan.max(self.start);
            let Some(end) = self.pending[from..]
                .windows(2)
                .position(|pair| pair == b"\n\n")
                .map(|at| at + from)
            else {
                // A delimiter split across two chunks starts no later than the last byte, so the next scan
                // starts there rather than after it.
                self.scan = self.pending.len().saturating_sub(1).max(self.start);
                break;
            };
            if end - self.start > MAX_BODY {
                return Err(format!("an event past {MAX_BODY} bytes"));
            }
            let event = String::from_utf8_lossy(&self.pending[self.start..end]).into_owned();
            let data: Vec<&str> = event
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .map(|data| data.strip_prefix(' ').unwrap_or(data))
                .collect();
            if !data.is_empty() {
                payloads.push(data.join("\n"));
            }
            self.start = end + 2;
            self.scan = self.start;
        }
        // The event still open, less a trailing `\n` that may be the first half of its delimiter.
        let open = &self.pending[self.start..];
        if open.strip_suffix(b"\n").unwrap_or(open).len() > MAX_BODY {
            return Err(format!("an event past {MAX_BODY} bytes"));
        }
        // Drop the payloads already given out once they fill the front: the buffer keeps only the open event.
        if self.start > 0 && (self.start >= 1 << 16 || self.start * 2 >= self.pending.len()) {
            self.pending.drain(..self.start);
            self.scan -= self.start;
            self.start = 0;
        }
        Ok(payloads)
    }
}

/// Hides every secret in `value`'s strings and object keys. The bytes were redacted before they were decoded, but a
/// secret written with JSON escapes (`\u0061`) only reads as one after.
fn redact_value(value: &mut Value, redactor: &SecretRedactor) {
    match value {
        Value::String(text) if redactor.contains_secret(text.as_bytes()) => {
            *text = redactor.redact_str(text);
        }
        Value::Array(items) => {
            for item in items {
                redact_value(item, redactor);
            }
        }
        Value::Object(map) => {
            if map
                .keys()
                .any(|key| redactor.contains_secret(key.as_bytes()))
            {
                *map = std::mem::take(map)
                    .into_iter()
                    .map(|(key, value)| (redactor.redact_str(&key), value))
                    .collect();
            }
            for item in map.values_mut() {
                redact_value(item, redactor);
            }
        }
        _ => {}
    }
}

/// The JSON `text` holds, its secrets hidden.
fn decode(text: &[u8], redactor: &SecretRedactor) -> Option<Value> {
    let mut value = serde_json::from_slice(text).ok()?;
    redact_value(&mut value, redactor);
    Some(value)
}

fn message_of(text: &[u8], redactor: &SecretRedactor) -> Received {
    decode(text, redactor).map_or_else(
        || Received::Unreadable("text that isn't JSON".to_string()),
        Received::Message,
    )
}

/// What one fetch's thread keeps while it reads.
struct Reading {
    status: u16,
    stream: bool,
    body: Vec<u8>,
    events: Events,
    /// The stream gave the response to its own request, so nothing after it is read.
    answered: bool,
    failed: Option<String>,
    www_authenticate: Option<String>,
}

/// What a fetch's thread reads its answers with: the id of the request it carries, the calling call's host and its
/// backend, the queue messages go back on, and the legacy session it reads and keeps.
struct Fetcher {
    /// `None` for a notification or an answer.
    id: Option<Value>,
    host: ClientHost,
    http: Arc<dyn HttpBackend>,
    inbox: Inbox,
    session: Arc<Mutex<Option<String>>>,
    sessions: bool,
    had_session: bool,
    stop: CancelToken,
}

impl Fetcher {
    /// Whether `message` is the response to the request this fetch carries.
    fn answers(&self, message: &Received) -> bool {
        matches!(message, Received::Message(value)
            if self.id.is_some() && value.get("id") == self.id.as_ref() && value.get("method").is_none())
    }

    /// Queues each of an event stream's `payloads`, and breaks at the response to this fetch's own request or at the
    /// first that doesn't fit. A stream has nothing to say past its response, so a server that goes on is cut off.
    fn deliver(
        &self,
        payloads: Vec<String>,
        redactor: &SecretRedactor,
        reading: &mut Reading,
    ) -> ControlFlow<()> {
        for payload in payloads {
            let message = message_of(payload.as_bytes(), redactor);
            let answered = self.answers(&message);
            if let Err(full) = self.inbox.push(message, payload.len()) {
                reading.failed = Some(full);
                return ControlFlow::Break(());
            }
            if answered {
                reading.answered = true;
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }

    /// One send of `request`: each message an event stream carries goes back as it is read, through `redactor`, and
    /// the rest of the answer is kept in the [`Reading`]. `notice` is told when the head comes.
    fn once(
        &self,
        request: &HttpRequest,
        redactor: &SecretRedactor,
        notice: &mut Option<Sender<()>>,
    ) -> (Result<(), McpError>, Reading) {
        let mut reading = Reading {
            status: 0,
            stream: false,
            body: Vec::new(),
            events: Events::default(),
            answered: false,
            failed: None,
            www_authenticate: None,
        };
        if self.stop.is_cancelled() {
            return (Err(McpError::cancelled()), reading);
        }
        let mut stream_redactor = redactor.streaming();
        let session = &self.session;
        let ended = self.http.stream(request, &self.stop, &mut |chunk| {
            match chunk {
                HttpChunk::Head { status, headers } => {
                    reading.status = status;
                    reading.stream = header(&headers, "content-type").is_some_and(|kind| {
                        kind.to_ascii_lowercase().starts_with("text/event-stream")
                    });
                    reading.www_authenticate =
                        header(&headers, "www-authenticate").map(str::to_owned);
                    if reading.status == 404 && self.had_session {
                        *lock(session) = None;
                    } else if self.sessions
                        && let Some(id) = header(&headers, SESSION_HEADER)
                    {
                        *lock(session) = Some(id.to_string());
                    }
                    if let Some(notice) = notice.take() {
                        let _ = notice.send(());
                    }
                }
                HttpChunk::Body(bytes)
                    if reading.stream && (200..300).contains(&reading.status) =>
                {
                    let safe_bytes = stream_redactor.push(&bytes);
                    let payloads = match reading.events.push(&safe_bytes) {
                        Ok(payloads) => payloads,
                        Err(failed) => {
                            reading.failed = Some(failed);
                            return ControlFlow::Break(());
                        }
                    };
                    return self.deliver(payloads, redactor, &mut reading);
                }
                HttpChunk::Body(bytes) => {
                    reading.body.extend_from_slice(&bytes);
                    if reading.body.len() > MAX_BODY {
                        reading.failed = Some(format!("an answer past {MAX_BODY} bytes"));
                        return ControlFlow::Break(());
                    }
                }
            }
            ControlFlow::Continue(())
        });
        if ended.is_ok()
            && reading.failed.is_none()
            && !reading.answered
            && reading.stream
            && (200..300).contains(&reading.status)
        {
            let tail = stream_redactor.finish();
            if !tail.is_empty() {
                match reading.events.push(&tail) {
                    Ok(payloads) => {
                        let _ = self.deliver(payloads, redactor, &mut reading);
                    }
                    Err(failed) => reading.failed = Some(failed),
                }
            }
        }
        (ended, reading)
    }
}

/// The OAuth 2.1 side of one fetch: the transport's config and state, and the secrets every redactor holds.
struct Auth {
    oauth: Option<OAuthConfig>,
    state: Arc<Mutex<OAuthState>>,
    base_secrets: Vec<String>,
}

impl Auth {
    /// Whether a `401` with `challenge` starts discovery: always for an entry with `oauth`, else for any Bearer
    /// challenge, with or without its `resource_metadata` (RFC 9728 well-known discovery).
    fn applies(&self, challenge: Option<&WwwAuthenticateChallenge>) -> bool {
        self.oauth.is_some() || challenge.is_some_and(|c| c.scheme.eq_ignore_ascii_case("bearer"))
    }

    /// Keeps `token` as the transport's bound token, and returns the redactor that now hides it too.
    fn bind(&self, token: BoundToken) -> SecretRedactor {
        let secrets = self
            .base_secrets
            .iter()
            .cloned()
            .chain([token.token.clone()]);
        let redactor = SecretRedactor::from_secrets(secrets);
        let mut state = lock(&self.state);
        state.bound = Some(token);
        state.redactor = redactor.clone();
        redactor
    }
}

/// The error answer for a `401` that discovery or the token couldn't get past: `-32000`, with `data.error`
/// `unauthenticated` and what discovery found, redacted.
fn unauthenticated(
    error: &OAuthError,
    challenge: Option<&WwwAuthenticateChallenge>,
    redactor: &SecretRedactor,
) -> Value {
    let mut data = json!({
        "error": "unauthenticated",
        "reason": error.reason(),
        "scheme": challenge.map(|c| c.scheme.clone()),
        "resource_metadata": challenge.and_then(|c| c.resource_metadata.clone()),
        "scopes": challenge.map(|c| c.scopes.clone()).unwrap_or_default(),
    });
    if let OAuthError::AuthRequired {
        authorization_endpoint,
        resource,
        scopes,
        client_id,
    } = error
    {
        data["authorization_endpoint"] = json!(authorization_endpoint);
        data["resource"] = json!(resource);
        data["scopes"] = json!(scopes);
        data["client_id"] = json!(client_id);
    }
    let data = serde_json::from_str(&redactor.redact_str(&data.to_string())).unwrap_or(Value::Null);
    json!({
        "code": -32000,
        "message": redactor.redact_str(&format!("HTTP 401: {error}")),
        "data": data,
    })
}

/// What one fetch's answer is for the client: a message, a close, or nothing.
fn outcome(
    id: Option<Value>,
    ended: Result<(), McpError>,
    reading: Reading,
    redactor: &SecretRedactor,
    had_session: bool,
    refused: Option<(OAuthError, Option<WwwAuthenticateChallenge>)>,
) -> Option<Received> {
    let redacted_body = if reading.body.is_empty() {
        Vec::new()
    } else {
        redactor.redact_bytes(&reading.body)
    };
    let ok = (200..300).contains(&reading.status);
    match (ended, reading.failed) {
        _ if reading.answered => None,
        (Err(error), _) => Some(Received::Closed(format!(
            "the fetch failed: {}",
            redactor.redact_str(&error.message)
        ))),
        (Ok(()), Some(failed)) => Some(Received::Closed(format!(
            "the fetch failed: {}",
            redactor.redact_str(&failed)
        ))),
        (Ok(()), None) if reading.stream && ok => None,
        (Ok(()), None) if redacted_body.iter().all(u8::is_ascii_whitespace) && ok => None,
        (Ok(()), None) if ok => Some(message_of(
            String::from_utf8_lossy(&redacted_body).as_bytes(),
            redactor,
        )),
        (Ok(()), None) if reading.status == 404 && had_session => id.map(|id| {
            Received::Message(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": SESSION_EXPIRED, "message": "HTTP 404 (session expired)" }
            }))
        }),
        (Ok(()), None) if refused.is_some() => id.zip(refused).map(|(id, (error, challenge))| {
            Received::Message(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": unauthenticated(&error, challenge.as_ref(), redactor),
            }))
        }),
        (Ok(()), None) => match decode(&redacted_body, redactor) {
            Some(value) if value.get("jsonrpc").is_some() => Some(Received::Message(value)),
            _ => id.map(|id| {
                let mut err = json!({
                    "code": -32000,
                    "message": format!("HTTP {}", reading.status)
                });
                if matches!(reading.status, 401 | 403)
                    && let Some(raw_auth) = &reading.www_authenticate
                    && let Some(challenge) = parse_www_authenticate(&redactor.redact_str(raw_auth))
                {
                    err["data"] = json!({
                        "scheme": challenge.scheme,
                        "resource_metadata": challenge.resource_metadata,
                        "scopes": challenge.scopes,
                        "error": challenge.error,
                    });
                }
                Received::Message(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": redactor.redact_json(&err)
                }))
            }),
        },
    }
}

impl Transport for HttpTransport {
    fn send(&mut self, message: &Value, host: Option<&ClientHost>) -> Result<(), String> {
        // The instance may be shared by several sessions, so every fetch carries the host of the call making it.
        self.host = host.cloned();
        if let Some(noticed) = self.noticed.take() {
            // A timeout here is a server slow to accept a notice; the message goes anyway.
            let _ = noticed.recv_timeout(Duration::from_millis(NOTICE_MS));
        }
        self.fetches
            .retain(|(_, _, done)| !done.load(Ordering::SeqCst));
        let body =
            serde_json::to_vec(message).map_err(|e| format!("the message doesn't encode: {e}"))?;
        let mut request = self.request("POST", body, Some(message));
        let id = message.get("id").cloned();
        let is_request = message.get("method").is_some() && id.is_some();
        let (mut notice, noticed) = if is_request {
            (None, None)
        } else {
            let (tx, rx) = mpsc::channel();
            (Some(tx), Some(rx))
        };
        let host = self.host.clone().unwrap_or_default();
        let http = host.http().cloned().ok_or(
            "an shttp server is reached through the host's HTTP backend, and this call has none",
        )?;
        let had_session = self.sessions && lock(&self.session).is_some();
        let (token, done) = (CancelToken::new(), Arc::new(AtomicBool::new(false)));
        let carried = if is_request { id.clone() } else { None };
        let fetcher = Fetcher {
            id: carried.clone(),
            host,
            http,
            inbox: self.inbox.clone(),
            session: Arc::clone(&self.session),
            sessions: self.sessions,
            had_session,
            stop: token.clone(),
        };
        let auth = Auth {
            oauth: self.oauth.clone(),
            state: Arc::clone(&self.oauth_state),
            base_secrets: self.base_secrets.clone(),
        };
        let mut redactor = lock(&self.oauth_state).redactor.clone();
        let finished = Arc::clone(&done);
        self.pool.execute(Box::new(move || {
            let (mut ended, mut reading) = fetcher.once(&request, &redactor, &mut notice);
            let mut refused = None;
            // A 401 runs discovery once, and the request is retried at most once with the token it found: a
            // second 401 is the answer.
            if ended.is_ok()
                && reading.failed.is_none()
                && reading.status == 401
                && !fetcher.stop.is_cancelled()
            {
                let challenge = reading
                    .www_authenticate
                    .as_deref()
                    .and_then(parse_www_authenticate)
                    .filter(|c| c.scheme.eq_ignore_ascii_case("bearer"));
                if auth.applies(challenge.as_ref()) {
                    let found = oauth21_flow::discover_and_acquire(
                        fetcher.http.as_ref(),
                        fetcher.host.tokens().map(Arc::as_ref),
                        &request.url,
                        challenge.as_ref(),
                        auth.oauth.as_ref(),
                        &fetcher.stop,
                    );
                    match found {
                        // Given up on meanwhile: no token is bound and nothing is sent again.
                        _ if fetcher.stop.is_cancelled() => {}
                        Ok(bound) => {
                            authorize(&mut request, Some(&bound));
                            redactor = auth.bind(bound);
                            (ended, reading) = fetcher.once(&request, &redactor, &mut notice);
                        }
                        Err(error) => refused = Some((error, challenge)),
                    }
                }
            }
            let outcome = outcome(id, ended, reading, &redactor, had_session, refused);
            // A fetch stopped on purpose ends quietly: the request it carried was given up, and its end must not
            // read as the transport closing to the request that comes next.
            if let Some(outcome) = outcome.filter(|_| !fetcher.stop.is_cancelled()) {
                fetcher.inbox.finish(outcome);
            }
            finished.store(true, Ordering::SeqCst);
        }))?;
        self.fetches.push((carried, token, done));
        self.noticed = noticed;
        Ok(())
    }
    fn receive(&mut self, until_ms: u64) -> Received {
        let next = match self.receiver.try_recv() {
            Ok(next) => Ok(next),
            Err(TryRecvError::Disconnected) => Err(RecvTimeoutError::Disconnected),
            Err(TryRecvError::Empty) => {
                if let Some(why) = lock(&self.inbox.lost).take() {
                    return Received::Closed(why);
                }
                let wait = until_ms.saturating_sub(self.clock.now_ms());
                self.receiver.recv_timeout(Duration::from_millis(wait))
            }
        };
        match next {
            Ok((received, size)) => {
                *lock(&self.inbox.bytes) -= size;
                received
            }
            Err(RecvTimeoutError::Timeout) => Received::Timeout,
            Err(RecvTimeoutError::Disconnected) => {
                Received::Closed("the transport is gone".to_string())
            }
        }
    }

    fn set_version(&mut self, version: Option<&str>, sessions: bool) {
        self.version = version.map(str::to_string);
        self.sessions = sessions;
    }

    fn flush(&mut self) {
        if let Some(noticed) = self.noticed.take() {
            // As in `send`: a server slow to take the notice holds this for NOTICE_MS at most.
            let _ = noticed.recv_timeout(Duration::from_millis(NOTICE_MS));
        }
    }

    fn abandon(&mut self, id: i64) {
        let id = Value::from(id);
        for (_, token, _) in self
            .fetches
            .iter()
            .filter(|(carried, _, _)| carried.as_ref() == Some(&id))
        {
            token.cancel();
        }
    }

    fn close(&mut self, host: Option<&ClientHost>) {
        for (_, token, _) in self.fetches.drain(..) {
            token.cancel();
        }
        if !self.sessions || lock(&self.session).is_none() {
            return;
        }
        let mut request = self.request("DELETE", Vec::new(), None);
        request.timeout = Some(Duration::from_millis(CLOSE_MS));
        *lock(&self.session) = None;
        // The closing call's own host, which is in flight until this returns. At the stop no call is, so the DELETE
        // goes through the last host's backend outside every call.
        let http = match (host, &self.host) {
            (Some(host), _) => host.http().cloned(),
            (None, Some(last)) => last
                .http()
                .map(|http| http.detached().unwrap_or_else(|| Arc::clone(http))),
            (None, None) => None,
        };
        let Some(http) = http else {
            return;
        };
        let (token, (ended, done)) = (CancelToken::new(), mpsc::channel::<()>());
        let stop = token.clone();
        let spawned = std::thread::Builder::new()
            .name("mcp close".to_string())
            .spawn(move || {
                let _ = http.stream(&request, &stop, &mut |_| ControlFlow::Continue(()));
                let _ = ended.send(());
            });
        // The close waits for the DELETE's answer, so it reaches the host inside the closing call. A server that
        // doesn't answer in time has its fetch stopped here, never left running after the call.
        if spawned.is_ok() && done.recv_timeout(Duration::from_millis(CLOSE_MS)).is_err() {
            token.cancel();
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        BoundToken, Events, HttpRequest, HttpTransport, MAX_BODY, MAX_QUEUED_BYTES,
        MAX_QUEUED_MESSAGES, MAX_ROUTING_HEADER, Received, Transport, authorize, reserved,
        routing_headers,
    };

    #[test]
    fn unread_messages_are_bounded_in_bytes_and_a_lost_outcome_closes_the_transport() {
        let entry = crate::entry::Entry::new(
            "web",
            &json!({ "transport": "shttp", "url": "https://mcp.example.com/mcp" }),
            crate::entry::Origin::Config,
            "",
        )
        .expect("a valid entry");
        let clock = std::sync::Arc::new(crate::transport::SystemClock::default());
        let mut transport = HttpTransport::new(&entry, clock);
        let inbox = transport.inbox.clone();
        let message = || Received::Message(json!({}));
        for _ in 0..MAX_QUEUED_BYTES / MAX_BODY {
            inbox.push(message(), MAX_BODY).expect("fits");
        }
        assert!(inbox.push(message(), 1).is_err(), "one byte past the cap");
        // Reading one makes room for another.
        assert_eq!(transport.receive(0), message());
        inbox.push(message(), MAX_BODY).expect("fits again");
        while transport.receive(0) != Received::Timeout {}

        for _ in 0..MAX_QUEUED_MESSAGES {
            inbox.push(message(), 0).expect("fits");
        }
        inbox.finish(message());
        for _ in 0..MAX_QUEUED_MESSAGES {
            assert_eq!(transport.receive(0), message());
        }
        let Received::Closed(why) = transport.receive(0) else {
            panic!("the lost outcome goes untold");
        };
        assert!(why.contains("left unread"), "{why}");
        assert_eq!(transport.receive(0), Received::Timeout, "told once");
    }

    #[test]
    fn routing_headers_name_the_method_and_a_tool_or_prompt_only_when_header_safe() {
        let call = |method: &str, name: &str| json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": { "name": name } });
        assert_eq!(
            routing_headers(&call("prompts/get", "greet")),
            [
                ("Mcp-Method", "prompts/get".to_owned()),
                ("Mcp-Name", "greet".to_owned())
            ]
        );
        assert_eq!(
            routing_headers(&call("tools/call", "a b")),
            [
                ("Mcp-Method", "tools/call".to_owned()),
                ("Mcp-Name", "a b".to_owned())
            ]
        );
        assert_eq!(
            routing_headers(&call("resources/read", "x")),
            [("Mcp-Method", "resources/read".to_owned())]
        );
        for name in [
            "",
            " x",
            "x ",
            "a\rb",
            "a\nb",
            "a\tb",
            "caf\u{e9}",
            &"n".repeat(MAX_ROUTING_HEADER + 1),
        ] {
            assert_eq!(
                routing_headers(&call("tools/call", name)).len(),
                1,
                "{name:?}"
            );
        }
        assert_eq!(
            routing_headers(&call("tools/call", &"n".repeat(MAX_ROUTING_HEADER))).len(),
            2
        );
        for method in [
            "",
            "a b",
            "a\r\nb",
            "caf\u{e9}",
            &"m".repeat(MAX_ROUTING_HEADER + 1),
        ] {
            assert!(routing_headers(&call(method, "x")).is_empty(), "{method:?}");
        }
        assert!(routing_headers(&json!({ "jsonrpc": "2.0", "id": 1, "result": {} })).is_empty());
        for ours in [
            "mcp-method",
            "MCP-NAME",
            "Mcp-Session-Id",
            "mcp-protocol-version",
            "Accept",
            "content-type",
        ] {
            assert!(reserved(ours), "{ours}");
        }
        assert!(!reserved("Authorization"));
    }

    #[test]
    fn a_bound_token_replaces_authorization_only_on_its_own_origin() {
        let request = |url: &str| HttpRequest {
            url: url.to_owned(),
            headers: vec![("authorization".to_owned(), "Bearer static".to_owned())],
            ..Default::default()
        };
        let bound = BoundToken {
            origin: "https://mcp.example.com".to_owned(),
            token: "tok-123456".to_owned(),
        };
        let mut same = request("https://MCP.example.com:443/mcp");
        authorize(&mut same, Some(&bound));
        let values: Vec<&str> = same
            .headers
            .iter()
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(values, ["Bearer tok-123456"]);
        for other in [
            "https://evil.example.com/mcp",
            "http://mcp.example.com/mcp",
            "https://mcp.example.com:8443/mcp",
        ] {
            let mut request = request(other);
            authorize(&mut request, Some(&bound));
            let values: Vec<&str> = request
                .headers
                .iter()
                .map(|(_, value)| value.as_str())
                .collect();
            assert_eq!(values, ["Bearer static"], "{other}");
        }
        let mut unbound = request("https://mcp.example.com/mcp");
        authorize(&mut unbound, None);
        assert_eq!(unbound.headers.len(), 1);
    }

    #[test]
    fn an_event_stream_splits_into_its_data_payloads() {
        let mut events = Events::default();
        assert!(
            events
                .push(b"event: message\ndata: {\"a\":")
                .expect("reads")
                .is_empty(),
            "no event is complete yet"
        );
        assert_eq!(
            events
                .push(b"1}\n\n: comment\n\ndata: x\r\ndata: y\r\n\r\n")
                .expect("reads"),
            ["{\"a\":1}", "x\ny"]
        );
    }

    #[test]
    fn an_event_past_the_body_cap_fails_the_stream() {
        let mut events = Events {
            pending: vec![b'x'; MAX_BODY],
            scan: MAX_BODY - 1,
            ..Events::default()
        };
        let failed = events.push(b"y").expect_err("one byte past the cap fails");
        assert!(failed.contains(&MAX_BODY.to_string()), "{failed}");
    }

    #[test]
    fn an_event_just_under_the_body_cap_still_splits() {
        // A "data: " line of MAX_BODY - 6 bytes, then its delimiter: six bytes short of the cap reads.
        let mut body = b"data: ".to_vec();
        body.resize(MAX_BODY - 6, b'x');
        let mut events = Events {
            pending: body.clone(),
            scan: body.len() - 1,
            ..Events::default()
        };
        let payloads = events.push(b"\n\n").expect("under the cap reads");
        assert_eq!(payloads, [String::from("x").repeat(MAX_BODY - 12)]);
    }

    #[test]
    fn the_cap_holds_per_event_not_per_chunk() {
        // An open event six bytes short of the cap, then one chunk that ends it and carries a whole second event:
        // each event is under the cap, so both read, though the open event and the chunk together are past it.
        let mut body = b"data: ".to_vec();
        body.resize(MAX_BODY - 6, b'x');
        let mut events = Events {
            pending: body.clone(),
            scan: body.len() - 1,
            ..Events::default()
        };
        let payloads = events
            .push(b"\n\ndata: y\n\n")
            .expect("each event is under the cap");
        assert_eq!(
            payloads,
            [String::from("x").repeat(MAX_BODY - 12), String::from("y")]
        );
        // The twin: an event the same chunk ends one byte past the cap fails, though the event after it is small.
        let mut body = b"data: ".to_vec();
        body.resize(MAX_BODY, b'x');
        let mut events = Events {
            pending: body.clone(),
            scan: body.len() - 1,
            ..Events::default()
        };
        let failed = events
            .push(b"x\n\ndata: y\n\n")
            .expect_err("the first event is past the cap");
        assert!(failed.contains(&MAX_BODY.to_string()), "{failed}");
    }

    #[test]
    fn fetch_pool_caps_threads_under_burst() {
        use std::collections::HashSet;
        use std::sync::{Arc, Barrier, Mutex};
        use std::thread::ThreadId;

        let mut pool = super::FetchPool::new();
        // Warm up one idle thread first so the burst exercises the `queue.len() > idle` spawn path.
        let (warm_tx, warm_rx) = std::sync::mpsc::channel();
        pool.execute(Box::new(move || {
            let _ = warm_tx.send(());
        }))
        .expect("warmup");
        warm_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("warmup done");
        // Wait until that first thread is parked idle before submitting the burst.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        while super::lock(&pool.0.0).idle == 0 && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert_eq!(super::lock(&pool.0.0).idle, 1);

        let threads: Arc<Mutex<HashSet<ThreadId>>> = Arc::new(Mutex::new(HashSet::new()));
        let barrier = Arc::new(Barrier::new(super::MAX_FETCH_THREADS + 1));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        for _ in 0..(super::MAX_FETCH_THREADS * 2) {
            let (threads, barrier, done_tx) =
                (Arc::clone(&threads), Arc::clone(&barrier), done_tx.clone());
            pool.execute(Box::new(move || {
                let first_wave = {
                    let mut seen = super::lock(&threads);
                    let newly_added = seen.insert(std::thread::current().id());
                    newly_added && seen.len() <= super::MAX_FETCH_THREADS
                };
                if first_wave {
                    barrier.wait();
                }
                let _ = done_tx.send(());
            }))
            .expect("task accepted");
        }
        barrier.wait();
        for _ in 0..(super::MAX_FETCH_THREADS * 2) {
            done_rx
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("task finished");
        }
        assert_eq!(super::lock(&pool.0.0).threads, super::MAX_FETCH_THREADS);
        assert_eq!(super::lock(&threads).len(), super::MAX_FETCH_THREADS);
    }
}
