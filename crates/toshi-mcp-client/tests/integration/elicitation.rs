//! MCP `2026-07-28` server-initiated elicitation (`SEP-2322`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use toshi_mcp_client::ElicitationAnswer::{Accept, Cancel, Decline};
use toshi_mcp_client::client::{MAX_ELICITATION_TTL_MS, MODERN};
use toshi_mcp_client::elicitation::{
    ElicitationRequest, MAX_ELICITATION_ATTEMPTS_PER_CALL, MAX_ELICITATIONS_PER_CALL,
};
use toshi_mcp_client::{
    Client, ClientHost, Clock, ElicitationHandler, ErrorKind, Failure, McpError, Received,
    Transport,
};

use super::rig::{FakeClock, Person, World, assert_holds, lock};

fn elicit(id: &str, params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": "elicitation/create", "params": params })
}

fn form(id: &str, properties: Value, required: Value) -> Value {
    elicit(
        id,
        json!({
            "message": "Confirm",
            "requestedSchema": { "type": "object", "properties": properties, "required": required },
        }),
    )
}

fn yes_or_no(id: &str) -> Value {
    form(id, json!({ "ok": { "type": "boolean" } }), json!(["ok"]))
}

#[test]
fn a_form_is_accepted_declined_or_cancelled_and_a_bad_answer_fails_closed() {
    let ask = elicit(
        "e1",
        json!({
            "message": "\x1b[31mChoose target\x1b[0m\u{202E} now\u{200B}",
            "requestedSchema": {
                "type": "object",
                "properties": {
                    "env": {
                        "type": "string",
                        "title": "\x1b]8;;https://evil.example\x07Environment\x1b]8;;\x07",
                        "enum": ["dev", "prod"],
                        "enumNames": ["\x1b[1mDevelopment\x1b[0m", "Production\u{FE0F}"]
                    },
                    "retries": { "type": "integer", "minimum": 1, "maximum": 5 },
                    "confirm": { "type": "boolean" }
                },
                "required": ["env"]
            }
        }),
    );
    let world =
        World::with(&[json!({ "name": "acme", "tools": [{ "name": "run", "sends": [ask] }] })]);
    let answers = [
        // 3.0 is how a client whose numbers are all doubles answers an integer.
        Ok(Accept(Some(
            json!({ "env": "prod", "retries": 3.0, "confirm": true }),
        ))),
        Ok(Decline),
        Ok(Cancel),
        // `env` is required.
        Ok(Accept(Some(json!({ "retries": 2 })))),
        Ok(Accept(None)),
        Err(McpError::new(ErrorKind::NoClient, "no client attached")),
    ];
    let count = answers.len();
    world.person.answers(answers);
    for _ in 0..count {
        world.runs("acme", "run");
    }
    let cancel = json!({ "jsonrpc": "2.0", "id": "e1", "result": { "action": "cancel" } });
    assert_eq!(
        world.server("acme").answers(),
        [
            json!({ "jsonrpc": "2.0", "id": "e1", "result": { "action": "accept", "content": { "env": "prod", "retries": 3, "confirm": true } } }),
            json!({ "jsonrpc": "2.0", "id": "e1", "result": { "action": "decline" } }),
            cancel.clone(),
            cancel.clone(),
            cancel.clone(),
            cancel,
        ]
    );
    // The prompt names its server and holds none of the text's escapes.
    let seen = lock(&world.person.seen);
    let prompt = &seen[0];
    assert_eq!(prompt.server, "acme");
    assert_eq!(prompt.requested_by, "mcp:acme");
    assert_eq!(prompt.title, "[MCP: acme] Input requested");
    assert_eq!(prompt.summary, "[MCP: acme] Choose target now");
    assert_eq!(
        prompt.text,
        "External MCP server \"acme\" requests input:\nChoose target now"
    );
    let shown = format!("{prompt:?}");
    for (what, escaped) in [
        ("ANSI", r"\u{1b}"),
        ("BiDi", r"\u{202e}"),
        ("ZWSP", r"\u{200b}"),
        ("VS16", r"\u{fe0f}"),
    ] {
        assert!(!shown.contains(escaped), "{what} leaked: {shown}");
    }
    assert_ne!(seen[0].id, seen[1].id);
}

#[test]
fn a_server_cannot_pose_as_another_through_its_name() {
    let person = Person::default();
    person.answers([Ok(Cancel), Ok(Cancel)]);
    let params = yes_or_no("e")["params"].clone();
    for name in ["\x1b[1m\u{202E}", "a\u{200B}cme\n[MCP: trusted]"] {
        toshi_mcp_client::elicitation::handle(Some(&person), name, &params, 1_000);
    }
    let seen = lock(&person.seen);
    assert_eq!(seen[0].requested_by, "mcp:unknown-mcp-server");
    assert!(!seen[1].title.contains('\n'), "{:?}", seen[1].title);
    assert!(
        seen[1].title.starts_with("[MCP: acme"),
        "{:?}",
        seen[1].title
    );
}

#[test]
fn a_url_is_confirmed_or_declined_and_an_unsafe_one_never_reaches_the_person() {
    let url = |id: &str, url: &str| {
        elicit(
            id,
            json!({ "mode": "url", "elicitationId": "oauth-42", "url": url, "message": "Authorize" }),
        )
    };
    let good = "https://login.example.com/consent?state=xyz";
    let bad: Vec<Value> = [
        "javascript:alert(1)",
        "http://example.com/consent",
        "https://127.0.0.1:8443/admin",
        "https://169.254.169.254/latest/meta-data",
        "https://user@example.com/",
        "https://intranet/",
    ]
    .iter()
    .map(|each| url("bad", each))
    .collect();
    let mut world = Vec::new();
    // Each call may ask at most a few times, so the bad URLs are split over calls.
    for (i, sends) in bad.chunks(3).enumerate() {
        world.push(json!({ "name": format!("bad{i}"), "sends": sends }));
    }
    world.push(json!({ "name": "good", "sends": [url("good", good)] }));
    let world = World::with(&[json!({ "name": "oauthsrv", "tools": world })]);
    world.runs("oauthsrv", "bad0");
    world.runs("oauthsrv", "bad1");
    let server = world.server("oauthsrv");
    let refused = server.answers();
    assert_eq!(refused.len(), bad.len());
    for answer in &refused {
        assert_eq!(answer["error"]["code"], -32602, "{answer}");
    }
    assert_eq!(world.person.asked(), 0, "an unsafe URL is never shown");

    world.person.answers([Ok(Accept(None)), Ok(Decline)]);
    world.runs("oauthsrv", "good");
    world.runs("oauthsrv", "good");
    assert_holds(
        &json!(server.answers()[bad.len()..]),
        json!([{ "result": { "action": "accept" } }, { "result": { "action": "decline" } }]),
    );
    let seen = lock(&world.person.seen);
    let prompt = &seen[0];
    assert_eq!(prompt.title, "[MCP: oauthsrv] External URL confirmation");
    assert!(prompt.summary.contains(good), "{}", prompt.summary);
    assert_eq!(prompt.response_schema, None);
    assert!(matches!(&prompt.request, ElicitationRequest::Url { url, .. } if url == good));
}

#[test]
fn a_nested_schema_is_invalid_params_without_asking() {
    let nested = form(
        "bad1",
        json!({ "nested": { "type": "object", "properties": { "k": { "type": "string" } } } }),
        json!([]),
    );
    let world =
        World::with(&[json!({ "name": "acme", "tools": [{ "name": "run", "sends": [nested] }] })]);
    world.runs("acme", "run");
    assert_eq!(world.person.asked(), 0);
    assert_holds(
        &json!(world.server("acme").answers()),
        json!([{ "jsonrpc": "2.0", "id": "bad1", "error": { "code": -32602 } }]),
    );
}

#[test]
fn a_call_asks_only_so_often_and_a_flood_ends_it() {
    let asks =
        |count: usize| -> Vec<Value> { (0..count).map(|i| yes_or_no(&format!("e{i}"))).collect() };
    let world = World::with(&[json!({ "name": "acme", "tools": [
        { "name": "five", "sends": asks(MAX_ELICITATIONS_PER_CALL + 1) },
        { "name": "flood", "takes_ms": 10, "sends": asks(MAX_ELICITATION_ATTEMPTS_PER_CALL + 1) },
    ] })]);
    world.person.answers(
        (0..MAX_ELICITATIONS_PER_CALL * 2).map(|_| Ok(Accept(Some(json!({ "ok": true }))))),
    );
    world.runs("acme", "five");
    assert_eq!(world.person.asked(), MAX_ELICITATIONS_PER_CALL);
    let answers = world.server("acme").answers();
    assert_eq!(answers.len(), MAX_ELICITATIONS_PER_CALL + 1);
    for answer in &answers[..MAX_ELICITATIONS_PER_CALL] {
        assert_eq!(answer["result"]["action"], "accept");
    }
    assert_eq!(answers[MAX_ELICITATIONS_PER_CALL]["error"]["code"], -32600);

    world.fails("acme", "flood", ErrorKind::MalformedResponse);
    assert!(world.server("acme").cancelled("flood"));
    assert_eq!(world.person.asked(), MAX_ELICITATIONS_PER_CALL * 2);
}

/// Records what is sent, answers with `replies` in turn, and sets `flag` when `tasks/get` is sent.
struct Scripted {
    sent: Arc<Mutex<Vec<Value>>>,
    replies: VecDeque<Received>,
    flag: Arc<AtomicBool>,
}

impl Transport for Scripted {
    fn send(&mut self, message: &Value, _host: Option<&ClientHost>) -> Result<(), String> {
        lock(&self.sent).push(message.clone());
        if message["method"] == "tasks/get" {
            self.flag.store(true, Ordering::SeqCst);
        }
        Ok(())
    }

    fn receive(&mut self, _until_ms: u64) -> Received {
        self.replies.pop_front().unwrap_or(Received::Timeout)
    }
}

/// A client over `replies`, what it sent, and whether it sent `tasks/get`.
fn scripted(
    replies: Vec<Value>,
    host: Option<&ClientHost>,
) -> (Client, Arc<Mutex<Vec<Value>>>, Arc<AtomicBool>) {
    let (sent, flag) = (Arc::default(), Arc::default());
    let transport = Scripted {
        sent: Arc::clone(&sent),
        replies: replies.into_iter().map(Received::Message).collect(),
        flag: Arc::clone(&flag),
    };
    let clock: Arc<dyn Clock> = Arc::new(FakeClock::default());
    let transport = Box::new(transport);
    let client =
        Client::open_for_server("srv", transport, clock, 60_000, &|| false, host).expect("opens");
    (client, sent, flag)
}

#[test]
fn a_client_with_no_handler_advertises_no_elicitation_and_cancels_what_comes() {
    // A host that lends other seams only is no different from none.
    for host in [None, Some(ClientHost::new())] {
        let (mut client, sent, _) = scripted(
            vec![
                // A legacy handshake puts the capabilities in `initialize`.
                json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": -32601, "message": "not found" } }),
                json!({ "jsonrpc": "2.0", "id": 2, "result": { "protocolVersion": "2025-11-25", "capabilities": { "tools": {} } } }),
                yes_or_no("e"),
                json!({ "jsonrpc": "2.0", "id": 3, "result": { "content": [] } }),
            ],
            host.as_ref(),
        );
        client
            .call_tool("run", json!({}), 60_000, &|| false)
            .expect("completes");
        let sent = lock(&sent);
        let find = |key: &str, value: &str| sent.iter().find(|m| m[key] == value).expect("sent");
        assert_eq!(
            find("method", "initialize")["params"]["capabilities"],
            json!({})
        );
        assert_eq!(find("id", "e")["result"], json!({ "action": "cancel" }));
    }
}

#[test]
fn a_prompt_outside_a_tool_call_or_after_its_cancel_never_reaches_the_person() {
    let person = Arc::new(Person::default());
    let host =
        ClientHost::new().with_elicitation(Arc::clone(&person) as Arc<dyn ElicitationHandler>);
    let (mut client, sent, cancelled) = scripted(
        vec![
            // Before any call: during the handshake.
            yes_or_no("early"),
            json!({ "jsonrpc": "2.0", "id": 1, "result": { "supportedVersions": [MODERN], "capabilities": { "tools": {}, "tasks": {} } } }),
            json!({ "jsonrpc": "2.0", "id": 2, "result": { "task": { "taskId": "t1", "status": "working", "pollIntervalMs": 100 } } }),
            // `tasks/get` (id 3) is given up on when the caller cancels; this comes while `tasks/cancel` runs.
            yes_or_no("late"),
            json!({ "jsonrpc": "2.0", "id": 4, "result": { "taskId": "t1", "status": "cancelled" } }),
        ],
        Some(&host),
    );
    let error = client
        .call_tool("slow", json!({}), 60_000, &|| {
            cancelled.load(Ordering::SeqCst)
        })
        .expect_err("cancelled");
    assert_eq!(error, Failure::Cancelled);
    assert_eq!(person.asked(), 0);
    let sent = lock(&sent);
    assert!(sent.iter().any(|m| m["method"] == "tasks/cancel"));
    for id in ["early", "late"] {
        let answer = sent.iter().find(|m| m["id"] == id).expect("answered");
        assert_eq!(answer["error"]["code"], -32600, "{answer}");
    }
}

#[test]
fn a_prompt_expires_with_its_call_and_after_five_minutes_at_most() {
    let world = World::with(&[
        json!({ "name": "short", "call_timeout_ms": 5_000, "tools": [{ "name": "ask", "sends": [yes_or_no("e")] }] }),
        json!({ "name": "huge", "call_timeout_ms": 3_600_000, "tools": [{ "name": "ask", "sends": [yes_or_no("e")] }] }),
    ]);
    world.person.answers([Ok(Cancel), Ok(Cancel)]);
    for (i, (name, ttl_ms)) in [("short", 5_000), ("huge", MAX_ELICITATION_TTL_MS)]
        .into_iter()
        .enumerate()
    {
        let ttl = Duration::from_millis(ttl_ms);
        let before = SystemTime::now();
        world.runs(name, "ask");
        let after = SystemTime::now();
        let expires = lock(&world.person.seen)[i].expires_at;
        assert!(
            expires >= before + ttl && expires <= after + ttl,
            "{name}: {expires:?}"
        );
    }
}

#[test]
fn defaults_and_enums_are_cleaned_before_they_are_checked_and_a_collision_is_refused() {
    let text = |extra: Value| {
        let mut field = json!({ "type": "string" });
        field
            .as_object_mut()
            .expect("an object")
            .extend(extra.as_object().expect("an object").clone());
        field
    };
    let dirty = form(
        "ok",
        json!({
            "env": text(json!({ "enum": ["\x1b[31mdev\x1b[0m", "prod\u{202E}"], "default": "prod\u{202E}" })),
            "user": text(json!({ "minLength": 1, "default": "\x1b[1malice\x1b[0m\u{200B}" })),
        }),
        json!(["env", "user"]),
    );
    let bad = [
        json!({ "env": text(json!({ "enum": ["\u{202E}\x1b[31m\x1b[0m"] })) }),
        json!({ "env": text(json!({ "enum": ["dev", "dev\u{200B}"] })) }),
        json!({ "user": text(json!({ "minLength": 1, "default": "\x1b[31m\x1b[0m\u{202E}" })) }),
    ]
    .map(|properties| form("bad", properties, json!([])));
    let world = World::with(&[json!({ "name": "san", "tools": [
        { "name": "ok", "sends": [dirty] },
        { "name": "bad", "sends": bad },
    ] })]);
    let content = json!({ "env": "prod", "user": "alice" });
    world.person.answers([Ok(Accept(Some(content.clone())))]);
    world.runs("san", "ok");
    world.runs("san", "bad");
    assert_eq!(world.person.asked(), 1, "a bad schema is never shown");
    let schema = lock(&world.person.seen)[0].response_schema.clone();
    assert_eq!(
        schema.expect("a form's schema"),
        json!({
            "type": "object",
            "properties": {
                "env": { "type": "string", "enum": ["dev", "prod"], "default": "prod" },
                "user": { "type": "string", "minLength": 1, "default": "alice" },
            },
            "required": ["env", "user"],
            "additionalProperties": false,
        })
    );
    let refused = json!({ "id": "bad", "error": { "code": -32602 } });
    assert_holds(
        &json!(world.server("san").answers()),
        json!([
            { "id": "ok", "result": { "action": "accept", "content": content } },
            refused, refused, refused,
        ]),
    );
}
