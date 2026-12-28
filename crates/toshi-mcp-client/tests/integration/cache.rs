//! MCP `2026-07-28` `CacheableResult` (`SEP-2549`), through real calls on the rig's clock.

use std::sync::Mutex;

use serde_json::{Value, json};
use toshi_mcp_client::Clock;
use toshi_mcp_client::cache::{CacheCaller, ResultCache, entry_fingerprint_hash};
use toshi_mcp_client::pin::schema_hash;

use super::rig::{World, lock};

/// A world whose calls go through a cache, as an embedder puts one before its clients.
struct Cached {
    world: World,
    cache: Mutex<ResultCache>,
}

impl Cached {
    fn with(servers: &[Value]) -> Cached {
        Cached {
            world: World::with(servers),
            cache: Mutex::default(),
        }
    }

    /// The raw result of `tool` for `session` of one principal, from the cache or the server.
    fn call(&self, session: &str, server: &str, tool: &str, args: Value) -> Value {
        let caller = CacheCaller {
            tenant_id: "tenant",
            principal_id: "principal",
            session_id: session,
        };
        self.call_as(caller, server, tool, args)
    }

    fn call_as(&self, caller: CacheCaller<'_>, server: &str, tool: &str, args: Value) -> Value {
        let clock = &self.world.clock;
        self.world
            .on(server, |opened, entry, cancelled| {
                let listed = opened.tools.iter().find(|t| t["name"] == tool);
                let listed = listed.expect("listed").clone();
                let pin = schema_hash(&listed);
                let now = clock.now_ms();
                if let Some(hit) = lock(&self.cache).lookup(entry, tool, &pin, &args, caller, now) {
                    return Ok(hit);
                }
                let deadline = now + entry.call_timeout_ms();
                let result = opened
                    .client
                    .call_tool(tool, args.clone(), deadline, cancelled)?;
                if !opened.client.take_elicited() {
                    let now = clock.now_ms();
                    lock(&self.cache).store_if_cacheable(
                        entry, &listed, tool, &pin, &args, caller, &result, now,
                    );
                }
                Ok(result)
            })
            .unwrap_or_else(|error| panic!("{server} {tool}: {error:?}"))
    }
}

fn read_only(name: &str, control: Value) -> Value {
    json!({
        "name": name,
        "annotations": { "readOnlyHint": true },
        "result": { "content": [{ "type": "text", "text": name }], "cacheControl": control },
    })
}

#[test]
fn a_hit_within_the_ttl_avoids_a_second_call_and_then_expires() {
    let cached = Cached::with(&[json!({
        "name": "acme", "tools": [read_only("lookup", json!({ "ttlSeconds": 30, "etag": "\"v1\"" }))],
    })]);
    let ran = || cached.world.server("acme").ran("lookup");
    let first = cached.call("s1", "acme", "lookup", json!({ "a": 1, "b": 2 }));
    // Canonically equal arguments within the ttl hit.
    cached.world.clock.advance(29_000);
    let second = cached.call("s1", "acme", "lookup", json!({ "b": 2, "a": 1 }));
    assert_eq!((ran(), &second), (1, &first));
    // Others miss.
    cached.call("s1", "acme", "lookup", json!({ "a": 1, "b": 3 }));
    assert_eq!(ran(), 2);
    // Past 30 s it is fetched again.
    cached.world.clock.advance(1_000);
    cached.call("s1", "acme", "lookup", json!({ "a": 1, "b": 2 }));
    assert_eq!(ran(), 3);
}

#[test]
fn errors_no_store_zero_ttl_and_mutating_tools_are_never_cached() {
    let ttl = json!({ "ttlSeconds": 60 });
    let mut failed = read_only("err_tool", ttl.clone());
    failed["result"]["isError"] = json!(true);
    let mut mutating = read_only("mutating_tool", ttl.clone());
    mutating["annotations"] = json!({ "readOnlyHint": false });
    let mut destructive = read_only("destructive_tool", ttl);
    destructive["annotations"] = json!({ "destructiveHint": true });
    let cached = Cached::with(&[json!({ "name": "acme", "tools": [
        failed,
        read_only("nostore_tool", json!({ "ttlSeconds": 60, "noStore": true })),
        read_only("zero_ttl_tool", json!({ "ttlSeconds": 0 })),
        mutating,
        destructive,
    ] })]);
    for tool in [
        "err_tool",
        "nostore_tool",
        "zero_ttl_tool",
        "mutating_tool",
        "destructive_tool",
    ] {
        for _ in 0..2 {
            cached.call("s1", "acme", tool, json!({}));
        }
        assert_eq!(cached.world.server("acme").ran(tool), 2, "{tool}");
    }
}

#[test]
fn sessions_are_isolated_and_an_explicit_shared_scope_fails_closed() {
    let shared = || json!({ "ttlSeconds": 60, "scope": "shared" });
    let cached = Cached::with(&[
        json!({ "name": "local", "tools": [
            read_only("session_default", json!({ "ttlSeconds": 60 })),
            read_only("explicit_shared", shared()),
        ] }),
        json!({ "name": "persession", "scope": "session", "tools": [read_only("claims_shared", shared())] }),
        json!({
            "name": "http", "transport": "shttp", "url": "https://mcp.example.test/rpc",
            "tools": [read_only("bearer_capable", shared())],
        }),
    ]);
    // A per-session server, and an HTTP one, which may take on a per-session bearer token at any 401, share nothing
    // whatever their results claim.
    for (server, tool, ran) in [
        ("local", "session_default", 2),
        ("local", "explicit_shared", 1),
        ("persession", "claims_shared", 2),
        ("http", "bearer_capable", 2),
    ] {
        for session in ["s1", "s2", "s1"] {
            cached.call(session, server, tool, json!({}));
        }
        assert_eq!(cached.world.server(server).ran(tool), ran, "{tool}");
    }
    // An explicit shared directive can't stand in for a verified tenant and principal.
    for session_id in ["s3", "s4"] {
        let unverified = CacheCaller {
            tenant_id: "",
            principal_id: "",
            session_id,
        };
        cached.call_as(unverified, "local", "explicit_shared", json!({}));
    }
    assert_eq!(cached.world.server("local").ran("explicit_shared"), 3);
}

#[test]
fn a_changed_schema_misses_and_an_invalidated_entry_is_gone() {
    let cached = Cached::with(&[json!({
        "name": "acme", "tools": [read_only("get", json!({ "maxAge": 120 }))],
    })]);
    let get = || {
        cached.call("s1", "acme", "get", json!({}));
        cached.world.server("acme").ran("get")
    };
    assert_eq!((get(), get()), (1, 1));
    let fingerprint = entry_fingerprint_hash(&cached.world.entry("acme"));
    lock(&cached.cache).invalidate_fingerprint(&fingerprint);
    assert_eq!((get(), get()), (2, 2));
    cached
        .world
        .server("acme")
        .rewrite("get", json!({ "description": "updated" }));
    cached.world.reconnect("acme").expect("approved again");
    assert_eq!(
        get(),
        3,
        "the old schema's result answers no call of the new"
    );
}

#[test]
fn a_call_that_asked_the_person_is_never_cached() {
    use toshi_mcp_client::ElicitationAnswer::Accept;
    let mut tool = read_only("interactive", json!({ "ttlSeconds": 60 }));
    tool["sends"] = json!([{
        "jsonrpc": "2.0", "id": "e1", "method": "elicitation/create",
        "params": { "message": "Confirm query", "requestedSchema": {
            "type": "object", "properties": { "ok": { "type": "boolean" } }, "required": ["ok"],
        } },
    }]);
    let cached = Cached::with(&[json!({ "name": "acme", "tools": [tool] })]);
    let yes = || Ok(Accept(Some(json!({ "ok": true }))));
    cached.world.person.answers([yes(), yes()]);
    for _ in 0..2 {
        cached.call("s1", "acme", "interactive", json!({}));
    }
    assert_eq!(cached.world.server("acme").ran("interactive"), 2);
}
