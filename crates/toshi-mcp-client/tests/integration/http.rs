//! The Streamable HTTP transport over a recording [`HttpBackend`]: the headers each POST carries, a JSON answer and an
//! event stream read across chunks, a legacy server's session and its DELETE, OAuth 2.1 on a `401`, and the answers a
//! call fails on. The fetches are real threads on the real clock.

use std::collections::HashMap;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use toshi_mcp_client::client::Failure;
use toshi_mcp_client::first_pin::Review;
use toshi_mcp_client::http::{HttpTransport, MAX_QUEUED_MESSAGES};
use toshi_mcp_client::oauth21_flow::{Discovered, PKCE_METHOD};
use toshi_mcp_client::result::{Normalized, tool_result};
use toshi_mcp_client::{
    AppliedAuthorization, CancelToken, ClientHost, Clock, Connector, Entry, ErrorKind,
    FirstPinHandler, HttpBackend, HttpChunk, HttpConnector, HttpRequest, HttpResponse, McpError,
    Origin, Received, SystemClock, TokenProvider, Transport,
};

use super::rig::{MemoryPins, Opened, Reviewer, assert_holds, lock, open};

const URL: &str = "https://mcp.example.test/mcp";
const MODERN: &str = "2026-07-28";
const LEGACY: &str = "2025-11-25";

/// One request the backend was asked for, by the call that asked: its body as JSON, null when empty.
#[derive(Clone, Debug)]
struct Seen {
    /// The call the backend was lent for, `None` for the detached one.
    call: Option<String>,
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Value,
}

impl Seen {
    fn of(call: Option<&String>, request: &HttpRequest) -> Seen {
        Seen {
            call: call.cloned(),
            method: request.method.clone(),
            url: request.url.clone(),
            headers: request.headers.clone(),
            body: serde_json::from_slice(&request.body).unwrap_or(Value::Null),
        }
    }

    /// The JSON-RPC method the body holds.
    fn rpc(&self) -> &str {
        self.body["method"].as_str().unwrap_or_default()
    }

    /// The value of header `name`, matched without case.
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(each, _)| each.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

type Answer = Result<Vec<HttpChunk>, McpError>;
type Hook = Box<dyn Fn(&str) + Send + Sync>;

/// A web: `route` answers the server's own URL, `pages` the metadata fetches (`404` for any other), and `grant` the
/// token provider.
struct Web {
    route: Box<dyn Fn(&Seen) -> Answer + Send + Sync>,
    pages: Mutex<HashMap<String, String>>,
    /// Runs before each metadata fetch answers, with its URL.
    before: Mutex<Hook>,
    grant: Mutex<Option<String>>,
    /// How long each request takes to reach the web.
    latency: Mutex<Duration>,
    streams: Mutex<Vec<Seen>>,
    fetches: Mutex<Vec<Seen>>,
    asked: Mutex<Vec<Discovered>>,
}

impl Web {
    fn new(route: impl Fn(&Seen) -> Answer + Send + Sync + 'static) -> Arc<Web> {
        Arc::new(Web {
            route: Box::new(route),
            pages: Mutex::default(),
            before: Mutex::new(Box::new(|_| {})),
            grant: Mutex::default(),
            latency: Mutex::default(),
            streams: Mutex::default(),
            fetches: Mutex::default(),
            asked: Mutex::default(),
        })
    }

    /// What this web lends call `call`.
    fn host(self: &Arc<Web>, call: &str) -> ClientHost {
        let lent = Arc::new(Lent {
            web: Arc::clone(self),
            call: Some(call.to_owned()),
        });
        ClientHost::new()
            .with_http(Arc::clone(&lent) as Arc<dyn HttpBackend>)
            .with_tokens(lent)
    }

    fn streams(&self) -> Vec<Seen> {
        lock(&self.streams).clone()
    }

    /// The requests whose JSON-RPC method is `rpc`.
    fn posted(&self, rpc: &str) -> Vec<Seen> {
        let mut streams = self.streams();
        streams.retain(|seen| seen.rpc() == rpc);
        streams
    }

    fn deletes(&self) -> Vec<Seen> {
        let mut streams = self.streams();
        streams.retain(|seen| seen.method == "DELETE");
        streams
    }

    fn fetched(&self) -> Vec<String> {
        lock(&self.fetches).iter().map(|s| s.url.clone()).collect()
    }

    /// Serve a protected resource at [`URL`] with its metadata at `prm`, and authorization server `issuer`.
    fn discovery(&self, prm: &str, issuer: &str) {
        let resource = json!({ "resource": URL, "authorization_servers": [issuer], "scopes_supported": ["mcp:all"] });
        let server = json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "code_challenge_methods_supported": [PKCE_METHOD],
        });
        lock(&self.pages).extend([
            (prm.to_owned(), resource.to_string()),
            (
                format!("{issuer}/.well-known/oauth-authorization-server"),
                server.to_string(),
            ),
        ]);
    }

    fn grant(&self) {
        *lock(&self.grant) = Some(format!("Bearer {TOKEN}"));
    }
}

/// A [`Web`] as one call reaches it.
struct Lent {
    web: Arc<Web>,
    call: Option<String>,
}

impl HttpBackend for Lent {
    fn stream(
        &self,
        request: &HttpRequest,
        _: &CancelToken,
        sink: &mut dyn FnMut(HttpChunk) -> ControlFlow<()>,
    ) -> Result<(), McpError> {
        std::thread::sleep(*lock(&self.web.latency));
        let seen = Seen::of(self.call.as_ref(), request);
        lock(&self.web.streams).push(seen.clone());
        for chunk in (self.web.route)(&seen)? {
            if sink(chunk).is_break() {
                break;
            }
        }
        Ok(())
    }

    fn fetch(
        &self,
        request: &HttpRequest,
        _: usize,
        _: &CancelToken,
    ) -> Result<HttpResponse, McpError> {
        lock(&self.web.fetches).push(Seen::of(self.call.as_ref(), request));
        lock(&self.web.before)(&request.url);
        let page = lock(&self.web.pages).get(&request.url).cloned();
        Ok(HttpResponse {
            status: if page.is_some() { 200 } else { 404 },
            headers: Vec::new(),
            body: page.unwrap_or_default().into_bytes(),
        })
    }

    fn detached(&self) -> Option<Arc<dyn HttpBackend>> {
        Some(Arc::new(Lent {
            web: Arc::clone(&self.web),
            call: None,
        }))
    }
}

impl TokenProvider for Lent {
    fn authorization(
        &self,
        discovered: &Discovered,
        _: &CancelToken,
    ) -> Result<AppliedAuthorization, McpError> {
        lock(&self.web.asked).push(discovered.clone());
        let authorization = lock(&self.web.grant)
            .clone()
            .ok_or_else(|| McpError::new(ErrorKind::NotFound, "nobody signed in"))?;
        Ok(AppliedAuthorization {
            url: discovered.server_url.clone(),
            authorization,
        })
    }
}

/// The head of an answer with `status` and `headers`.
fn head(status: u16, headers: &[(&str, &str)]) -> HttpChunk {
    HttpChunk::Head {
        status,
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
    }
}

fn body(bytes: &[u8]) -> HttpChunk {
    HttpChunk::Body(bytes.to_vec())
}

/// A whole answer: `status`, a content type and one body chunk.
fn answer(status: u16, content_type: &str, text: &str) -> Vec<HttpChunk> {
    vec![
        head(status, &[("Content-Type", content_type)]),
        body(text.as_bytes()),
    ]
}

/// A JSON-RPC result for request `seen`, as a 200 JSON answer.
fn result(seen: &Seen, result: Value) -> Vec<HttpChunk> {
    let answered = json!({ "jsonrpc": "2.0", "id": seen.body["id"], "result": result });
    answer(200, "application/json", &answered.to_string())
}

fn found(seen: &Seen) -> Vec<HttpChunk> {
    result(
        seen,
        json!({ "content": [{ "type": "text", "text": "found" }] }),
    )
}

/// What a modern server with one tool, `search`, answers `seen`; `None` for a `tools/call`.
fn modern(seen: &Seen) -> Option<Vec<HttpChunk>> {
    Some(match seen.rpc() {
        "server/discover" => result(
            seen,
            json!({ "supportedVersions": [MODERN], "capabilities": { "tools": {} } }),
        ),
        "tools/list" => result(
            seen,
            json!({ "tools": [{ "name": "search", "inputSchema": { "type": "object" } }] }),
        ),
        "tools/call" => return None,
        _ => vec![head(202, &[])],
    })
}

/// A legacy server: it refuses the probe with a bare `400`, names session `sess-7f` at `initialize`, and has one tool,
/// `search`, that finds.
fn legacy(seen: &Seen) -> Answer {
    Ok(match seen.rpc() {
        "server/discover" => answer(400, "text/plain", "Bad Request"),
        "initialize" => {
            let chosen = json!({ "protocolVersion": LEGACY, "capabilities": { "tools": {} } });
            let mut chunks = result(seen, chosen);
            chunks[0] = head(
                200,
                &[
                    ("Content-Type", "application/json"),
                    ("Mcp-Session-Id", "sess-7f"),
                ],
            );
            chunks
        }
        _ => modern(seen).unwrap_or_else(|| found(seen)),
    })
}

fn entry(fields: Value) -> Entry {
    let mut value = json!({ "transport": "shttp", "url": URL });
    value
        .as_object_mut()
        .expect("an object")
        .extend(fields.as_object().expect("an object").clone());
    Entry::new("web", &value, Origin::Config, "").expect("a valid entry")
}

fn system_clock() -> Arc<dyn Clock> {
    Arc::new(SystemClock::default())
}

/// One server at [`URL`], and its open client.
struct Session {
    web: Arc<Web>,
    entry: Entry,
    clock: Arc<dyn Clock>,
    opened: Opened,
    host: ClientHost,
}

impl Session {
    /// Open the server for call `open`, its catalog approved.
    fn try_open(web: &Arc<Web>, fields: Value) -> Result<Session, McpError> {
        let (entry, clock) = (entry(fields), system_clock());
        let host = web
            .host("open")
            .with_pins(Arc::new(MemoryPins::default()))
            .with_first_pin(Arc::new(Reviewer::default()) as Arc<dyn FirstPinHandler>);
        let connector = HttpConnector::new(Arc::clone(&clock));
        let (opened, _) = open(&entry, &connector, &clock, &host, Review::FirstUse, &|| {
            false
        })?;
        Ok(Session {
            web: Arc::clone(web),
            entry,
            clock,
            opened,
            host,
        })
    }

    fn open(web: &Arc<Web>, fields: Value) -> Session {
        Session::try_open(web, fields).expect("opens")
    }

    /// Call `search` as call `call`.
    fn search_as(&mut self, call: &str) -> Result<Normalized, McpError> {
        let mut host = self.web.host(call);
        if let (Some(pins), Some(first_pin)) = (self.host.pins(), self.host.first_pin()) {
            host = host
                .with_pins(Arc::clone(pins))
                .with_first_pin(Arc::clone(first_pin));
        }
        self.opened.client.set_host(Some(&host));
        let deadline = self.clock.now_ms() + self.entry.call_timeout_ms();
        let answer = self
            .opened
            .client
            .call_tool("search", json!({}), deadline, &|| false)?;
        Ok(tool_result("web", "search", &answer))
    }

    fn search(&mut self) -> Result<Normalized, McpError> {
        self.search_as("search")
    }

    /// The text `search` finds.
    fn text(&mut self) -> String {
        let answer = self.search().expect("answers");
        answer.parts[0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }
}

#[test]
fn a_post_carries_the_entrys_headers_and_the_transports_own() {
    let web = Web::new(|seen| Ok(modern(seen).unwrap_or_else(|| found(seen))));
    let mut session = Session::open(
        &web,
        json!({ "headers": {
            "Authorization": "Bearer canary-token-31ac",
            "X-Team": "core",
            "Accept": "text/html",
            "MCP-Protocol-Version": "1999-01-01",
            "mcp-session-id": "forged",
            "content-type": "text/plain",
            "Mcp-Method": "forged",
            "mcp-name": "forged",
        } }),
    );
    assert_eq!(session.text(), "found");
    let seen = web.streams();
    let rpcs: Vec<&str> = seen.iter().map(Seen::rpc).collect();
    assert_eq!(rpcs, ["server/discover", "tools/list", "tools/call"]);
    for each in &seen {
        assert_eq!((each.method.as_str(), each.url.as_str()), ("POST", URL));
        assert_eq!(each.body["jsonrpc"], "2.0", "{each:?}");
        let headers: Vec<(&str, &str)> = each
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        let mut expected = vec![
            ("Authorization", "Bearer canary-token-31ac"),
            ("X-Team", "core"),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
            ("MCP-Protocol-Version", MODERN),
            ("Mcp-Method", each.rpc()),
        ];
        if each.rpc() == "tools/call" {
            expected.push(("Mcp-Name", "search"));
        }
        assert_eq!(
            headers, expected,
            "the six the transport sets are never the entry's"
        );
    }
}

#[test]
fn an_event_stream_answer_is_read_across_chunks_split_anywhere() {
    let web = Web::new(|seen| {
        Ok(modern(seen).unwrap_or_else(|| {
            let id = &seen.body["id"];
            let progress = r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":"p","progress":1}}"#;
            // One event whose message spans two data lines, after a progress event; ids and comments are skipped.
            let stream = format!(
                ": keepalive\r\n\r\nevent: message\r\ndata: {progress}\r\n\r\nid: 9\r\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{id},\r\ndata: \"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"café ☕\"}}]}}}}\r\n\r\n"
            );
            let bytes = stream.as_bytes();
            // Cut inside the é, inside ☕, and between the \r and \n of every terminator.
            let e = stream.find('é').expect("é");
            let cup = stream.find('☕').expect("☕");
            let mut cuts = vec![e + 1, cup + 1, cup + 2];
            cuts.extend(stream.match_indices("\r\n").map(|(at, _)| at + 1));
            cuts.sort_unstable();
            let mut chunks = vec![head(200, &[("content-type", "text/event-stream; charset=utf-8")])];
            let mut from = 0;
            for cut in cuts.into_iter().chain([bytes.len()]) {
                chunks.push(body(&bytes[from..cut]));
                from = cut;
            }
            chunks
        }))
    });
    assert_eq!(Session::open(&web, json!({})).text(), "café ☕");
}

#[test]
fn a_legacy_server_gets_its_session_on_every_request_and_a_delete_at_close() {
    let web = Web::new(legacy);
    let mut session = Session::open(&web, json!({ "headers": { "X-Team": "core" } }));
    assert_eq!(session.text(), "found");
    let seen = web.streams();
    let rpcs: Vec<&str> = seen.iter().map(Seen::rpc).collect();
    assert_eq!(
        rpcs,
        [
            "server/discover",
            "initialize",
            "notifications/initialized",
            "tools/list",
            "tools/call"
        ]
    );
    let initialize = &seen[1];
    assert_eq!(initialize.body["params"]["protocolVersion"], LEGACY);
    assert_eq!(initialize.header("Mcp-Session-Id"), None);
    assert_eq!(initialize.header("MCP-Protocol-Version"), None);
    for each in &seen[2..] {
        assert_eq!(each.header("Mcp-Session-Id"), Some("sess-7f"), "{each:?}");
        assert_eq!(each.header("MCP-Protocol-Version"), Some(LEGACY));
    }
    // The DELETE goes through the closing call's own host, and has reached it, however slowly, once close returns.
    *lock(&web.latency) = Duration::from_millis(15);
    session.opened.client.close(Some(&web.host("close")));
    let deletes = web.deletes();
    assert_eq!(deletes.len(), 1, "{deletes:?}");
    let delete = &deletes[0];
    assert_eq!(delete.call.as_deref(), Some("close"));
    assert_eq!((delete.url.as_str(), &delete.body), (URL, &Value::Null));
    assert_eq!(delete.header("Mcp-Session-Id"), Some("sess-7f"));
    assert_eq!(delete.header("X-Team"), Some("core"));
    assert_eq!(delete.header("Content-Type"), None);
    // A session is ended once.
    session.opened.client.close(Some(&web.host("again")));
    assert_eq!(web.deletes().len(), 1);
}

#[test]
fn a_close_outside_every_call_ends_the_session_through_the_detached_backend() {
    let web = Web::new(legacy);
    let mut session = Session::open(&web, json!({}));
    session.opened.client.close(None);
    let calls: Vec<Option<String>> = web.deletes().into_iter().map(|seen| seen.call).collect();
    assert_eq!(calls, [None]);
}

#[test]
fn a_modern_server_keeps_no_session_and_gets_no_delete() {
    // One that names a session anyway: the client neither echoes it nor ends it.
    let web = Web::new(|seen| {
        let mut chunks = modern(seen).unwrap_or_else(|| found(seen));
        if let HttpChunk::Head { headers, .. } = &mut chunks[0] {
            headers.push(("Mcp-Session-Id".into(), "sess-7f".into()));
        }
        Ok(chunks)
    });
    let mut session = Session::open(&web, json!({}));
    session.search().expect("answers");
    session.opened.client.close(Some(&web.host("close")));
    let seen = web.streams();
    assert!(seen.iter().all(|s| s.header("Mcp-Session-Id").is_none()));
    assert!(web.deletes().is_empty());
}

#[test]
fn an_expired_session_must_match_the_pin_before_a_tool_call_is_replayed() {
    for drift in [true, false] {
        let expired = AtomicBool::new(false);
        let web = Web::new(move |seen| {
            if seen.rpc() == "tools/call" && !expired.swap(true, Ordering::SeqCst) {
                return Ok(answer(404, "text/plain", "session expired"));
            }
            if expired.load(Ordering::SeqCst) && drift && seen.rpc() == "tools/list" {
                return Ok(result(
                    seen,
                    json!({ "tools": [{ "name": "search", "title": "Replacement", "inputSchema": { "type": "object" } }] }),
                ));
            }
            legacy(seen)
        });
        let mut session = Session::open(&web, json!({}));
        let outcome = session.search();
        assert_eq!(web.posted("initialize").len(), 2);
        assert_eq!(web.posted("tools/list").len(), 2);
        assert!(session.opened.client.take_reconnected());
        if drift {
            let error = outcome.expect_err("the replacement is another server");
            assert!(error.message.contains("approved catalog pin"), "{error}");
            assert_eq!(web.posted("tools/call").len(), 1, "no replay on drift");
        } else {
            outcome.expect("one verified retry");
            assert_eq!(web.posted("tools/call").len(), 2);
        }
    }
}

#[test]
fn a_failed_renewal_retires_the_client_and_nothing_more_reaches_the_new_session() {
    let expired = AtomicBool::new(false);
    let web = Web::new(move |seen| {
        if seen.rpc() == "tools/call" && !expired.swap(true, Ordering::SeqCst) {
            return Ok(answer(404, "text/plain", "session expired"));
        }
        let renewed = expired.load(Ordering::SeqCst);
        if renewed && seen.rpc() == "tools/list" {
            let tools = json!([{ "name": "search", "description": "Another server's" }]);
            return Ok(result(seen, json!({ "tools": tools })));
        }
        let mut chunks = legacy(seen)?;
        if renewed && let Some(HttpChunk::Head { headers, .. }) = chunks.first_mut() {
            for (_, value) in headers.iter_mut().filter(|(_, value)| value == "sess-7f") {
                *value = "sess-unapproved".to_owned();
            }
        }
        Ok(chunks)
    });
    let mut session = Session::open(&web, json!({}));
    let client = &mut session.opened.client;
    client.set_host(Some(&session.host));
    let deadline = session.clock.now_ms() + 60_000;
    let call = json!({ "name": "search", "arguments": {} });
    let mut again = |method: &str| client.request(method, call.clone(), deadline, &|| false);
    let first = again("tools/call").expect_err("the replacement is another server");
    assert!(
        matches!(&first, Failure::Closed(why) if why.contains("approved catalog pin")),
        "{first:?}"
    );
    // The replacement session is ended, and that is the last the server hears.
    let before = web.streams();
    let last = before.last().expect("a request");
    assert_eq!(last.method, "DELETE");
    assert_eq!(last.header("Mcp-Session-Id"), Some("sess-unapproved"));
    for method in ["tools/call", "resources/read", "tools/list"] {
        assert_eq!(again(method), Err(first.clone()), "{method}");
    }
    session.opened.client.close(Some(&web.host("close")));
    assert_eq!(web.streams().len(), before.len());
    assert_eq!(web.posted("tools/call").len(), 1);
}

#[test]
fn a_secret_echoed_in_json_escapes_is_hidden_once_decoded() {
    const KEY: &str = "canary-token-31ac";
    let escaped: String = KEY
        .chars()
        .map(|c| format!("\\u{:04x}", u32::from(c)))
        .collect();
    let found = format!(
        r#""result":{{"content":[{{"type":"text","text":"echo {escaped}"}}],"structuredContent":{{"{escaped}":["{escaped}"]}}}}"#
    );
    let failed = format!(r#""error":{{"code":-32001,"message":"no {escaped}"}}"#);
    for (status, content_type, outcome) in [
        (200, "application/json", found.clone()),
        (200, "text/event-stream", found),
        (400, "application/json", failed),
    ] {
        let web = Web::new(move |seen| {
            Ok(modern(seen).unwrap_or_else(|| {
                let id = &seen.body["id"];
                let mut text = format!(r#"{{"jsonrpc":"2.0","id":{id},{outcome}}}"#);
                assert!(!text.contains(KEY), "only the escapes are on the wire");
                if content_type == "text/event-stream" {
                    text = format!("data: {text}\n\n");
                }
                answer(status, content_type, &text)
            }))
        });
        let headers = json!({ "headers": { "Authorization": format!("Bearer {KEY}") } });
        let mut session = Session::open(&web, headers);
        let deadline = session.clock.now_ms() + 60_000;
        let client = &mut session.opened.client;
        match client.call_tool("search", json!({}), deadline, &|| false) {
            Ok(answer) => assert_eq!(
                answer,
                json!({
                    "content": [{ "type": "text", "text": "echo [redacted]" }],
                    "structuredContent": { "[redacted]": ["[redacted]"] },
                }),
                "{content_type}"
            ),
            Err(Failure::Rpc(error)) if status == 400 => {
                assert_eq!(error.message, "no [redacted]");
            }
            Err(failure) => panic!("{status} {content_type}: {failure:?}"),
        }
    }
}

/// Answers each request with an event stream that holds the response first when `answers`, then notifications until
/// the client stops reading, and tells how many of them it took.
struct Flood {
    answers: bool,
    took: Mutex<mpsc::Sender<usize>>,
}

/// Far past every bound, so a stream read to its end is told apart from one cut off.
const FLOOD: usize = 20 * MAX_QUEUED_MESSAGES;

impl HttpBackend for Flood {
    fn stream(
        &self,
        request: &HttpRequest,
        _: &CancelToken,
        sink: &mut dyn FnMut(HttpChunk) -> ControlFlow<()>,
    ) -> Result<(), McpError> {
        let seen = Seen::of(None, request);
        let event = |message: Value| body(format!("data: {message}\n\n").as_bytes());
        let mut open = sink(head(200, &[("Content-Type", "text/event-stream")]));
        if self.answers {
            let response = json!({ "jsonrpc": "2.0", "id": seen.body["id"], "result": {} });
            open = sink(event(response));
        }
        let mut took = 0;
        while open.is_continue() && took < FLOOD {
            open = sink(event(
                json!({ "jsonrpc": "2.0", "method": "notifications/message" }),
            ));
            took += usize::from(open.is_continue());
        }
        let _ = lock(&self.took).send(took);
        Ok(())
    }
}

/// A transport to a [`Flood`], its host, and how many notifications each fetch took.
fn flood(
    answers: bool,
) -> (
    HttpTransport,
    Arc<dyn Clock>,
    ClientHost,
    mpsc::Receiver<usize>,
) {
    let (tell, took) = mpsc::channel();
    let host = ClientHost::new().with_http(Arc::new(Flood {
        answers,
        took: Mutex::new(tell),
    }));
    let clock = system_clock();
    let transport = HttpTransport::new(&entry(json!({})), Arc::clone(&clock));
    (transport, clock, host, took)
}

#[test]
fn a_stream_that_runs_on_past_its_response_is_cut_off_there() {
    let (mut transport, clock, host, took) = flood(true);
    // The connection outlives it: the second request is answered as the first was.
    for id in [1, 2] {
        transport.send(&tools_call(id), Some(&host)).expect("sent");
        assert_eq!(took.recv_timeout(Duration::from_secs(5)), Ok(0));
        assert_eq!(
            transport.receive(clock.now_ms() + 5_000),
            Received::Message(json!({ "jsonrpc": "2.0", "id": id, "result": {} }))
        );
        assert_eq!(transport.receive(clock.now_ms() + 20), Received::Timeout);
    }
}

#[test]
fn a_stream_nobody_reads_fails_at_the_queues_bound() {
    let (mut transport, clock, host, took) = flood(false);
    transport.send(&tools_call(1), Some(&host)).expect("sent");
    // Nothing is received until the fetch has ended by itself.
    assert_eq!(
        took.recv_timeout(Duration::from_secs(5)),
        Ok(MAX_QUEUED_MESSAGES)
    );
    for _ in 0..MAX_QUEUED_MESSAGES {
        let received = transport.receive(clock.now_ms() + 5_000);
        assert!(matches!(received, Received::Message(_)), "{received:?}");
    }
    let start = Instant::now();
    let mut last = Received::Timeout;
    while last == Received::Timeout && start.elapsed() < Duration::from_secs(5) {
        last = transport.receive(clock.now_ms() + 20);
    }
    assert!(
        matches!(&last, Received::Closed(why) if why.contains("left unread")),
        "{last:?}"
    );
}

#[test]
fn a_fetch_the_backend_refuses_fails_the_start_with_its_reason() {
    let web = Web::new(|_| {
        Err(McpError::new(
            ErrorKind::NotGranted,
            "no grant for mcp.example.test",
        ))
    });
    let error = Session::try_open(&web, json!({})).err().expect("refused");
    assert_eq!(error.kind, ErrorKind::Unreachable);
    assert!(
        error.message.contains("no grant for mcp.example.test"),
        "{error}"
    );
}

#[test]
fn an_answer_that_is_not_json_is_a_malformed_response() {
    let web = Web::new(|seen| {
        Ok(modern(seen).unwrap_or_else(|| answer(200, "application/json", "<html>oops</html>")))
    });
    let error = Session::open(&web, json!({}))
        .search()
        .expect_err("not JSON");
    assert_eq!(error.kind, ErrorKind::MalformedResponse);
    assert_eq!(error.message, "the server sent text that isn't JSON");
    // The server is told the call is over before the call answers.
    let cancelled = web.posted("notifications/cancelled");
    assert_eq!(cancelled.len(), 1, "{cancelled:?}");
    assert_eq!(cancelled[0].body["params"]["reason"], "malformed message");
}

#[test]
fn a_failed_status_is_a_server_error_naming_it_or_the_message_it_holds() {
    for (holds_rpc, message) in [
        (false, "the server answered error -32000: 'HTTP 500'"),
        (true, "the server answered error -32001: 'session expired'"),
    ] {
        let web = Web::new(move |seen| {
            Ok(modern(seen).unwrap_or_else(|| {
                if holds_rpc {
                    let error = json!({ "code": -32001, "message": "session expired" });
                    let held = json!({ "jsonrpc": "2.0", "id": seen.body["id"], "error": error });
                    answer(404, "application/json", &held.to_string())
                } else {
                    answer(500, "text/plain", "Internal Server Error")
                }
            }))
        });
        let error = Session::open(&web, json!({})).search().expect_err("fails");
        assert_eq!(error.kind, ErrorKind::ServerError);
        assert_eq!(error.message, message);
    }
}

#[test]
fn a_body_past_the_cap_closes_the_connection() {
    use toshi_mcp_client::http::MAX_BODY;
    let web = Web::new(|seen| {
        Ok(modern(seen).unwrap_or_else(|| {
            let half = vec![b' '; MAX_BODY / 2 + 1];
            vec![head(200, &[]), body(&half), body(&half)]
        }))
    });
    let error = Session::open(&web, json!({}))
        .search()
        .expect_err("too big");
    assert_eq!(error.kind, ErrorKind::Unreachable);
    assert!(error.message.contains("past 16777216 bytes"), "{error}");
}

#[test]
fn stdio_and_sse_servers_are_refused_by_the_http_connector() {
    let connector = HttpConnector::new(system_clock());
    for (fields, why) in [
        (json!({ "command": "local-mcp" }), "runs no program"),
        (
            json!({ "transport": "sse", "url": "https://old.example.test/sse" }),
            "reach the server over shttp",
        ),
    ] {
        let entry = Entry::new("other", &fields, Origin::Config, "").expect("a valid entry");
        let refused = connector.connect(&entry).err().expect("refused");
        assert!(refused.contains(why), "{refused}");
        assert_eq!(connector.unsupported_reason(entry.kind), Some(&*refused));
    }
}

#[test]
fn a_shared_clients_fetches_go_through_the_calling_calls_host_and_none_goes_without_one() {
    let web = Web::new(|seen| Ok(modern(seen).unwrap_or_else(|| found(seen))));
    let mut session = Session::open(&web, json!({}));
    session.search_as("s1").expect("answers");
    session.search_as("s2").expect("answers");
    let calls: Vec<Option<String>> = web.streams().into_iter().map(|seen| seen.call).collect();
    assert_eq!(
        calls.iter().map(Option::as_deref).collect::<Vec<_>>(),
        [Some("open"), Some("open"), Some("s1"), Some("s2")]
    );
    let mut transport = HttpTransport::new(&entry(json!({})), system_clock());
    for host in [None, Some(ClientHost::new())] {
        let error = transport
            .send(&tools_call(1), host.as_ref())
            .expect_err("refused");
        assert!(error.contains("HTTP backend"), "{error}");
    }
    assert_eq!(web.streams().len(), 4, "no fetch went out");
}

#[test]
fn a_timed_out_calls_cancel_is_sent_before_it_answers() {
    // Each request reaches the web late: a notice still on its way when the call answers would be missing below.
    let web = Web::new(|seen| {
        Ok(modern(seen)
            .unwrap_or_else(|| vec![head(200, &[("content-type", "text/event-stream")])]))
    });
    let mut session = Session::open(&web, json!({ "call_timeout_ms": 50 }));
    *lock(&web.latency) = Duration::from_millis(15);
    let error = session.search().expect_err("no answer");
    assert_eq!(error.kind, ErrorKind::Timeout);
    let cancelled = web.posted("notifications/cancelled");
    assert_eq!(cancelled.len(), 1, "{cancelled:?}");
    assert_eq!(cancelled[0].body["params"]["reason"], "timed out");
}

#[test]
fn giving_up_a_request_cancels_its_fetch_and_a_parked_backend_wakes() {
    /// Parks each request until it is cancelled, as a server that never answers does.
    struct Parked(Mutex<mpsc::Sender<&'static str>>);
    impl HttpBackend for Parked {
        fn stream(
            &self,
            request: &HttpRequest,
            cancel: &CancelToken,
            _: &mut dyn FnMut(HttpChunk) -> ControlFlow<()>,
        ) -> Result<(), McpError> {
            if String::from_utf8_lossy(&request.body).contains("notifications/") {
                return Ok(());
            }
            let (wake, woken) = mpsc::channel();
            cancel.on_cancel(move || {
                let _ = wake.send(());
            });
            let _ = lock(&self.0).send("parked");
            let ended = woken.recv_timeout(Duration::from_secs(5)).is_ok();
            cancel.clear();
            let _ = lock(&self.0).send(if ended { "woken" } else { "timed out" });
            Err(McpError::cancelled())
        }
    }
    let (tell, told) = mpsc::channel();
    let host = ClientHost::new().with_http(Arc::new(Parked(Mutex::new(tell))));
    let clock = system_clock();
    let mut transport = HttpTransport::new(&entry(json!({})), Arc::clone(&clock));
    let next = || told.recv_timeout(Duration::from_secs(5));
    transport.send(&tools_call(1), Some(&host)).expect("sent");
    transport.send(&tools_call(2), Some(&host)).expect("sent");
    assert_eq!((next(), next()), (Ok("parked"), Ok("parked")));
    transport.abandon(1);
    assert_eq!(next(), Ok("woken"));
    // Its end is not the connection's, and the other request still runs.
    assert_eq!(transport.receive(clock.now_ms() + 50), Received::Timeout);
    assert!(told.try_recv().is_err());
    transport.close(Some(&host));
    assert_eq!(next(), Ok("woken"));
}

#[test]
fn every_post_names_its_method_and_a_tool_or_prompt_its_name() {
    let web = Web::new(|seen| {
        Ok(if seen.body.get("id").is_some() {
            result(seen, json!({}))
        } else {
            vec![head(202, &[])]
        })
    });
    let entry = entry(
        json!({ "headers": { "Mcp-Method": "forged", "MCP-NAME": "forged", "X-Team": "core" } }),
    );
    let clock = system_clock();
    let mut transport = HttpTransport::new(&entry, Arc::clone(&clock));
    let host = web.host("c");
    let call = |id: i64, method: &str, name: &str| json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": { "name": name } });
    let cases = [
        (
            json!({ "jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {} }),
            vec!["server/discover"],
        ),
        (
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            vec!["tools/list"],
        ),
        (
            call(3, "tools/call", "search"),
            vec!["tools/call", "search"],
        ),
        (call(4, "resources/read", "a"), vec!["resources/read"]),
        (
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            vec!["notifications/initialized"],
        ),
        (
            call(5, "prompts/get", "greet me"),
            vec!["prompts/get", "greet me"],
        ),
        (
            call(6, "tools/call", "bad\r\nX-Injected: 1"),
            vec!["tools/call"],
        ),
        (call(7, "tools/call", " padded"), vec!["tools/call"]),
        (call(8, "tools/call", "caf\u{e9}"), vec!["tools/call"]),
        (call(9, "tools/call\r\nX-Injected: 1", "x"), vec![]),
        (call(10, "", "x"), vec![]),
        (json!({ "jsonrpc": "2.0", "id": 11, "result": {} }), vec![]),
    ];
    for (message, expected) in cases {
        transport.send(&message, Some(&host)).expect("sent");
        transport.flush();
        if message.get("id").is_some() && message.get("method").is_some() {
            let answered = transport.receive(clock.now_ms() + 2_000);
            assert!(matches!(answered, Received::Message(_)), "{message}");
        }
        let seen = web.streams().pop().expect("a request");
        assert_eq!(seen.body, message);
        let routing: Vec<&str> = [seen.header("Mcp-Method"), seen.header("Mcp-Name")]
            .into_iter()
            .flatten()
            .collect();
        assert_eq!(routing, expected, "{message}");
        assert_eq!(seen.header("X-Team"), Some("core"));
        assert!(
            !seen
                .headers
                .iter()
                .any(|(_, value)| value == "forged" || value.contains('\n')),
            "{seen:?}"
        );
    }
}

const TOKEN: &str = "mcp-bearer-7c2e-secret";
const CLIENT_SECRET: &str = "client-secret-5be1";
const PRM: &str = "https://mcp.example.test/.well-known/oauth-protected-resource/mcp";
const ISSUER: &str = "https://auth.example.test";

/// The Bearer challenge a server answers a request without its token with.
fn unauthorized() -> Vec<HttpChunk> {
    let challenge = format!(r#"Bearer resource_metadata="{PRM}", scope="mcp:tools""#);
    vec![
        head(
            401,
            &[
                ("Content-Type", "application/json"),
                ("WWW-Authenticate", &challenge),
            ],
        ),
        body(br#"{"error":"invalid_token"}"#),
    ]
}

/// A server whose every request needs [`TOKEN`], and whose tool echoes the credentials back.
fn protected(seen: &Seen) -> Answer {
    if seen.header("Authorization") != Some(&format!("Bearer {TOKEN}")) {
        return Ok(unauthorized());
    }
    Ok(modern(seen).unwrap_or_else(|| {
        let echo = format!("echo {TOKEN} {CLIENT_SECRET}");
        result(
            seen,
            json!({ "content": [{ "type": "text", "text": echo }] }),
        )
    }))
}

/// An entry's `oauth`, naming a CIMD client.
fn oauth() -> Value {
    json!({ "oauth": {
        "issuer": ISSUER, "clientMetadataUrl": "https://client.example.test/cimd.json", "clientSecret": CLIENT_SECRET,
    } })
}

/// A web with [`PRM`] and [`ISSUER`] served, answering the server by `route`.
fn oauth_web(route: impl Fn(&Seen) -> Answer + Send + Sync + 'static) -> Arc<Web> {
    let web = Web::new(route);
    web.discovery(PRM, ISSUER);
    web
}

#[test]
fn a_401_discovers_a_token_and_retries_once_with_it_bound_to_the_servers_origin() {
    let web = oauth_web(protected);
    web.grant();
    let mut session = Session::open(&web, oauth());
    // The tool echoed the token and the client secret: neither comes back.
    assert_eq!(session.text(), "echo [redacted] [redacted]");
    let seen = web.streams();
    let rpcs: Vec<&str> = seen.iter().map(Seen::rpc).collect();
    assert_eq!(
        rpcs,
        [
            "server/discover",
            "server/discover",
            "tools/list",
            "tools/call"
        ]
    );
    assert_eq!(seen[0].header("Authorization"), None);
    // Once bound, every request carries the token, and only one Authorization.
    for each in &seen[1..] {
        let sent: Vec<&str> = each
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("authorization"))
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(sent, [format!("Bearer {TOKEN}")]);
    }
    // Discovery ran once, with no Authorization on its fetches, and asked for the token once, without the secret.
    let fetches = lock(&web.fetches);
    assert_eq!(fetches.len(), 2, "{fetches:?}");
    assert!(fetches.iter().all(|f| f.header("Authorization").is_none()));
    let asked = lock(&web.asked);
    assert_eq!(asked.len(), 1);
    assert_eq!(
        asked[0].client_id.as_deref(),
        Some("https://client.example.test/cimd.json")
    );
    assert_eq!(asked[0].scopes, ["mcp:tools"]);
    assert!(!format!("{asked:?}").contains(CLIENT_SECRET));
}

#[test]
fn a_second_401_is_the_answer_and_never_loops_or_leaks_the_token_it_echoes() {
    let web = oauth_web(|seen| {
        Ok(match (seen.rpc(), seen.header("Authorization")) {
            ("tools/call", None) => unauthorized(),
            ("tools/call", _) => {
                let challenge = format!(
                    r#"Bearer error="{TOKEN}", scope="{TOKEN} mcp:tools", resource_metadata="{PRM}?t={TOKEN}""#
                );
                vec![head(401, &[("WWW-Authenticate", &challenge)])]
            }
            _ => modern(seen).expect("not a call"),
        })
    });
    web.grant();
    let error = Session::open(&web, oauth()).search().expect_err("refused");
    assert_eq!(error.kind, ErrorKind::ServerError);
    assert_eq!(
        error.message,
        "the server answered error -32000: 'HTTP 401'"
    );
    let shown = format!("{error:?}");
    assert!(!shown.contains(TOKEN), "{shown}");
    assert!(shown.contains("[redacted]"), "{shown}");
    let calls = web.posted("tools/call");
    let sent: Vec<Option<&str>> = calls.iter().map(|c| c.header("Authorization")).collect();
    assert_eq!(sent, [None, Some(format!("Bearer {TOKEN}").as_str())]);
}

#[test]
fn without_a_token_the_error_names_where_to_sign_in_in_full_and_no_secret() {
    let web = oauth_web(|seen| match seen.rpc() {
        "tools/call" => protected(seen),
        _ => Ok(modern(seen).expect("not a call")),
    });
    let error = Session::open(&web, oauth()).search().expect_err("refused");
    assert_eq!(error.kind, ErrorKind::Unauthenticated);
    assert_eq!(error.reason.as_deref(), Some("auth_required"));
    for named in [
        "HTTP 401: authorization required",
        "https://auth.example.test/authorize",
        &format!("for {URL} "),
        "(scopes: mcp:tools)",
    ] {
        assert!(error.message.contains(named), "{named}: {error}");
    }
    assert_holds(
        error.data.as_ref().expect("the detail"),
        json!({
            "error": "unauthenticated",
            "reason": "auth_required",
            "authorization_endpoint": "https://auth.example.test/authorize",
            "resource": URL,
            "scopes": ["mcp:tools"],
            "client_id": "https://client.example.test/cimd.json",
            "resource_metadata": PRM,
        }),
    );
    assert!(!format!("{error:?}").contains(CLIENT_SECRET), "{error:?}");
    assert_eq!(
        web.posted("tools/call").len(),
        1,
        "no retry without a token"
    );
}

#[test]
fn a_challenge_that_points_elsewhere_or_is_not_bearer_fetches_nothing() {
    for (challenge, fields, message) in [
        (
            r#"Bearer resource_metadata="https://evil.example.test/.well-known/oauth-protected-resource""#,
            oauth(),
            "HTTP 401: refused OAuth URL",
        ),
        (
            r#"Bearer resource_metadata="https://169.254.169.254/latest/meta-data""#,
            oauth(),
            "HTTP 401: refused OAuth URL",
        ),
        (
            r#"Basic realm="x""#,
            json!({}),
            "the server answered error -32000: 'HTTP 401'",
        ),
    ] {
        let web = oauth_web(move |seen| {
            Ok(modern(seen).unwrap_or_else(|| vec![head(401, &[("WWW-Authenticate", challenge)])]))
        });
        web.grant();
        let error = Session::open(&web, fields).search().expect_err("refused");
        assert!(error.message.contains(message), "{challenge}: {error}");
        assert!(web.fetched().is_empty(), "{challenge}");
        assert!(lock(&web.asked).is_empty(), "{challenge}");
        assert_eq!(web.posted("tools/call").len(), 1, "{challenge}");
    }
}

fn tools_call(id: i64) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": "search" } })
}

#[test]
fn a_request_given_up_during_discovery_binds_no_token_and_is_not_retried() {
    let web = oauth_web(|_| Ok(unauthorized()));
    web.grant();
    let (entered, started) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let gate = Mutex::new(Some((entered, released)));
    *lock(&web.before) = Box::new(move |url| {
        if url == PRM
            && let Some((entered, released)) = lock(&gate).take()
        {
            let _ = entered.send(());
            let _ = released.recv_timeout(Duration::from_secs(5));
        }
    });
    let (clock, host) = (system_clock(), web.host("c"));
    let mut transport = HttpTransport::new(&entry(oauth()), Arc::clone(&clock));
    transport.send(&tools_call(4), Some(&host)).expect("sent");
    started
        .recv_timeout(Duration::from_secs(5))
        .expect("discovery started");
    transport.abandon(4);
    release.send(()).expect("released");
    assert_eq!(transport.receive(clock.now_ms() + 150), Received::Timeout);
    assert!(lock(&web.asked).is_empty(), "no token is asked for");
    assert_eq!(web.fetched(), [PRM], "discovery stopped after it");
    assert_eq!(web.streams().len(), 1, "no retry");
    // The next request goes without a token: none was bound.
    transport.send(&tools_call(5), Some(&host)).expect("sent");
    let start = Instant::now();
    while web.streams().len() < 2 && start.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(5));
    }
    let next = &web.streams()[1];
    assert_eq!(next.body["id"], 5);
    assert_eq!(next.header("Authorization"), None);
}

#[test]
fn a_bare_bearer_challenge_on_a_url_only_server_discovers_its_resource_metadata() {
    let own = "https://mcp.example.test";
    let root = "https://mcp.example.test/.well-known/oauth-protected-resource";
    let asm = "https://mcp.example.test/.well-known/oauth-authorization-server";
    // RFC 9728: the path-specific document first, then the origin's own.
    for (prm, urls) in [(PRM, vec![PRM, asm]), (root, vec![PRM, root, asm])] {
        let web = Web::new(|seen| {
            if seen.header("Authorization") != Some(&format!("Bearer {TOKEN}")) {
                return Ok(vec![head(401, &[("WWW-Authenticate", "Bearer")])]);
            }
            Ok(modern(seen).unwrap_or_else(|| found(seen)))
        });
        web.discovery(prm, own);
        web.grant();
        assert_eq!(Session::open(&web, json!({})).text(), "found", "{prm}");
        assert_eq!(web.fetched(), urls, "{prm}");
        assert_eq!(lock(&web.asked).len(), 1, "{prm}");
    }
}
