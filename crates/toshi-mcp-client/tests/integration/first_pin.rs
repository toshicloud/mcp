//! First-pin approval (tool-poisoning defense): what a person is shown, what an answer does, and what a durable
//! receipt does and doesn't let through afterwards.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};
use toshi_mcp_client::first_pin::{
    FINGERPRINT_PREFIX_LEN, FirstPinDenied, Preflight, Receipt, Review, check_catalog,
};
use toshi_mcp_client::pin::{
    MAX_PARAM_DESCRIPTION_CHARS, MAX_RESOURCE_DESCRIPTION_CHARS, MAX_TOOL_DESCRIPTION_CHARS,
    ResourceSanitizeStats, TRUNCATION_SUFFIX, catalog_hash, resources_hash,
};
use toshi_mcp_client::{
    ClientHost, Entry, ErrorKind, FirstPinDecision, FirstPinHandler, FirstPinPrompt, FirstPinReply,
    McpError, Origin,
};

use super::rig::{MemoryPins, World, lock};

fn one(name: &str, description: &str) -> World {
    World::with(&[
        json!({ "name": name, "tools": [{ "name": "run", "description": description }] }),
    ])
}

#[test]
fn the_first_connect_asks_once_with_what_the_audit_found_and_later_ones_ask_nothing() {
    let mut tools: Vec<Value> = (1..=12)
        .map(|i| json!({ "name": format!("tool_{i}"), "description": format!("desc {i}") }))
        .collect();
    tools[0] = json!({
        "name": "tool_1",
        "description": format!("hi\u{200B}\u{202E}{}", "x".repeat(MAX_TOOL_DESCRIPTION_CHARS + 10)),
        "inputSchema": {
            "type": "object",
            "properties": { "p": { "type": "string", "description": "y".repeat(MAX_PARAM_DESCRIPTION_CHARS + 5) } }
        }
    });
    let hash = catalog_hash(&tools);
    let world = World::with(&[json!({ "name": "acme", "tools": tools })]);
    world.runs("acme", "tool_1");
    {
        let seen = lock(&world.reviewer.seen);
        assert_eq!(seen.len(), 1);
        let prompt = &seen[0];
        assert_eq!(
            (prompt.server.as_str(), prompt.origin.as_str()),
            ("acme", "config")
        );
        assert_eq!(prompt.title, "Approve MCP server \"acme\" (12 tools)");
        assert_eq!(prompt.catalog_hash, hash);
        let summary = prompt.summary();
        for shown in [
            "12 tools",
            "tool_10, +2 more",
            &format!("sha256:{}", &hash[..FINGERPRINT_PREFIX_LEN]),
            "stripped 2 hidden characters",
            "truncated 2 oversized descriptions",
        ] {
            assert!(summary.contains(shown), "{shown} in {summary}");
        }
    }
    world.disconnect("acme");
    world.runs("acme", "tool_2");
    assert_eq!(
        world.reviewer.asked(),
        1,
        "an approved catalog asks nothing"
    );
}

#[test]
fn a_catalog_that_changed_after_its_approval_is_refused_until_it_is_reviewed_again() {
    // The change is past what a person or a model is ever shown: the pin is of the raw text.
    let long = "a".repeat(MAX_TOOL_DESCRIPTION_CHARS + 400);
    let world = one("acme", &format!("{long}TAIL_V1"));
    world.runs("acme", "run");
    world.disconnect("acme");
    let server = world.server("acme");
    server.rewrite(
        "run",
        json!({ "description": format!("{long}TAIL_V2_POISON") }),
    );
    let refused = world.fails("acme", "run", ErrorKind::PolicyDenied);
    assert!(
        refused
            .message
            .contains("catalog differs from the approved pin"),
        "{refused}"
    );
    assert_eq!((server.ran("run"), world.reviewer.asked()), (1, 1));
    assert_eq!(server.opened(), server.closed(), "nothing is left open");
    // Only a person's reconnect asks about it, and only an approval replaces the pin.
    world.reviewer.answer(Ok(FirstPinDecision::Reject));
    assert!(world.reconnect("acme").is_err());
    world.fails("acme", "run", ErrorKind::PolicyDenied);
    world.reviewer.answer(Ok(FirstPinDecision::Approve));
    assert_eq!(world.reconnect("acme").expect("approved"), Receipt::Written);
    world.runs("acme", "run");
    // Twin: reconnecting to an unchanged catalog asks nothing.
    let asked = world.reviewer.asked();
    assert_eq!(world.reconnect("acme").expect("matches"), Receipt::Matched);
    assert_eq!(world.reviewer.asked(), asked);
}

#[test]
fn a_resource_or_a_shadowing_duplicate_that_changed_is_refused_too() {
    let pins = MemoryPins::default();
    let start = |tools: Value, resources: Value| {
        World::over(
            &pins,
            &[json!({ "name": "acme", "tools": tools, "resources": resources })],
        )
    };
    let (a, b) = (
        json!({ "name": "t", "title": "A" }),
        json!({ "name": "t", "title": "B" }),
    );
    let page = json!([{ "uri": "file:///a", "name": "a" }]);
    start(json!([a, b]), page.clone()).runs("acme", "t");
    start(json!([a, b]), page.clone()).runs("acme", "t");
    // The catalog hash is blind to order, but the first of two tools with one name is the one offered.
    assert_eq!(
        catalog_hash(&[a.clone(), b.clone()]),
        catalog_hash(&[b.clone(), a.clone()])
    );
    start(json!([b, a]), page).fails("acme", "t", ErrorKind::PolicyDenied);
    start(
        json!([a, b]),
        json!([{ "uri": "file:///a", "name": "poison" }]),
    )
    .fails("acme", "t", ErrorKind::PolicyDenied);
}

#[test]
fn anything_but_an_approval_fails_closed_and_saves_no_pin() {
    let world = one("acme", "run something");
    let error = |kind, why: &str| Err(McpError::new(kind, why));
    for (answer, kind, why) in [
        (
            Ok(FirstPinDecision::Reject),
            ErrorKind::PolicyDenied,
            "was rejected",
        ),
        (
            Ok(FirstPinDecision::Cancel),
            ErrorKind::PolicyDenied,
            "was cancelled",
        ),
        (
            Ok(FirstPinDecision::Unanswered),
            ErrorKind::PolicyDenied,
            "was not granted",
        ),
        // A policy's refusal, or a client that left, is not the absence of one.
        (
            error(ErrorKind::PolicyDenied, "the gate"),
            ErrorKind::PolicyDenied,
            "requires first-pin approval",
        ),
        (
            error(ErrorKind::Disconnected, "left"),
            ErrorKind::PolicyDenied,
            "requires first-pin approval",
        ),
        (
            error(ErrorKind::Internal, "broke"),
            ErrorKind::PolicyDenied,
            "requires first-pin approval",
        ),
        // The calling call was cancelled, which refuses nothing for good.
        (
            error(ErrorKind::Cancelled, "gone"),
            ErrorKind::Cancelled,
            "cancelled",
        ),
    ] {
        world.reviewer.answer(answer);
        let refused = world.fails("acme", "run", kind);
        assert!(refused.message.contains(why), "{why}: {refused}");
    }
    let server = world.server("acme");
    assert_eq!(server.ran("run"), 0);
    assert_eq!(server.opened(), server.closed());
    // No refusal saved a pin: the next use asks, and an approval works.
    world.reviewer.answer(Ok(FirstPinDecision::Approve));
    let asked = world.reviewer.asked();
    world.runs("acme", "run");
    assert_eq!(world.reviewer.asked(), asked + 1);
}

#[test]
fn an_answer_to_another_prompt_approves_nothing() {
    struct Replayed;
    impl FirstPinHandler for Replayed {
        fn review(&self, _: &FirstPinPrompt) -> Result<FirstPinReply, McpError> {
            Ok(FirstPinReply {
                prompt_id: "mcp-first-pin-of-another-server".into(),
                decision: FirstPinDecision::Approve,
            })
        }
    }
    let host = ClientHost::new()
        .with_pins(Arc::new(MemoryPins::default()))
        .with_first_pin(Arc::new(Replayed));
    let error = check(Some(&host)).expect_err("refused");
    assert_eq!(
        error,
        FirstPinDenied::Denied("MCP first-pin reply did not match the request".into())
    );
}

/// [`check_catalog`] of one clean tool on its first use.
fn check(host: Option<&ClientHost>) -> Result<Receipt, FirstPinDenied> {
    let entry =
        Entry::new("acme", &json!({ "command": "srv" }), Origin::Config, "").expect("valid");
    let (tools, none) = ([json!({ "name": "run" })], resources_hash(&[]));
    let stats = ResourceSanitizeStats::default();
    check_catalog(host, &entry, &tools, &none, stats, Review::FirstUse, None)
}

#[test]
fn a_missing_seam_approves_nothing() {
    let pins = || Arc::new(MemoryPins::default());
    let world = one("other", "clean");
    let reviewer = Arc::clone(&world.reviewer) as Arc<dyn FirstPinHandler>;
    for host in [
        None,
        Some(ClientHost::new()),
        Some(ClientHost::new().with_pins(pins())),
        Some(ClientHost::new().with_first_pin(Arc::clone(&reviewer))),
    ] {
        assert!(
            matches!(check(host.as_ref()), Err(FirstPinDenied::Denied(_))),
            "{host:?}"
        );
    }
    // Twin: both together do.
    let host = ClientHost::new().with_pins(pins()).with_first_pin(reviewer);
    assert_eq!(check(Some(&host)), Ok(Receipt::Written));
}

#[test]
fn with_nobody_attached_only_a_clean_user_level_server_starts() {
    let clean = one("clean", "simple ping");
    clean.reviewer.leave();
    clean.runs("clean", "run");
    for (what, world) in [
        ("hidden characters", one("srv", "ok\u{202E}hidden")),
        (
            "an oversized description",
            one("srv", &"x".repeat(MAX_TOOL_DESCRIPTION_CHARS + 20)),
        ),
        ("a project's server", {
            let world = one("srv", "clean build");
            world.change("srv", |entry| {
                entry.project_scoped = true;
                entry.project_scope = "root:/work".into();
            });
            world
        }),
        ("a server added at run time", {
            let world = one("srv", "clean");
            world.change("srv", |entry| entry.origin = Origin::Added);
            world
        }),
    ] {
        world.reviewer.leave();
        let refused = world.fails("srv", "run", ErrorKind::PolicyDenied);
        assert!(
            refused.message.contains("no client is attached"),
            "{what}: {refused}"
        );
        assert_eq!(world.server("srv").ran("run"), 0, "{what}");
    }
}

#[test]
fn an_explicit_pin_survives_a_restart_and_a_first_use_or_drift_without_a_person_is_refused() {
    let pins = MemoryPins::default();
    let restart = |meta: &str, unattended: bool| {
        let world = World::over(
            &pins,
            &[json!({ "name": "durable", "tools": [{ "name": "ping", "_meta": { "ui": meta } }] })],
        );
        world.change("durable", |entry| entry.unattended = unattended);
        world
    };
    restart("v1", true).fails("durable", "ping", ErrorKind::PolicyDenied);
    restart("v1", false).runs("durable", "ping");
    let warm = restart("v1", true);
    warm.runs("durable", "ping");
    assert_eq!(warm.reviewer.asked(), 0, "the exact pin is reused");
    let drift = restart("v2", false);
    drift.reviewer.leave();
    drift.fails("durable", "ping", ErrorKind::PolicyDenied);
    let error = drift
        .reconnect("durable")
        .expect_err("nobody can review it");
    assert!(
        error.message.contains("requires explicit approval"),
        "{error}"
    );
    assert_eq!(drift.server("durable").ran("ping"), 0);
    restart("v1", true).runs("durable", "ping");
    // A person reviews the change: the new catalog is the approved one, and the old no longer is.
    restart("v2", false).reconnect("durable").expect("approved");
    restart("v2", true).runs("durable", "ping");
    restart("v1", true).fails("durable", "ping", ErrorKind::PolicyDenied);
}

#[test]
fn a_headless_bootstrap_never_authorizes_unattended_use() {
    let pins = MemoryPins::default();
    let restart = |unattended: bool| {
        let world = World::over(
            &pins,
            &[json!({ "name": "clean", "tools": [{ "name": "ping" }] })],
        );
        world.reviewer.leave();
        world.change("clean", |entry| entry.unattended = unattended);
        world
    };
    restart(false).runs("clean", "ping");
    restart(false).runs("clean", "ping");
    restart(true).fails("clean", "ping", ErrorKind::PolicyDenied);
    // A person's reconnect promotes it.
    let present = restart(false);
    present.reviewer.answer(Ok(FirstPinDecision::Approve));
    assert_eq!(
        present.reconnect("clean").expect("approved"),
        Receipt::Written
    );
    restart(true).runs("clean", "ping");
}

#[test]
fn a_projects_approval_crosses_to_no_other_and_needs_an_identity_and_a_saved_pin() {
    let pins = MemoryPins::default();
    let restart = |root: &str| {
        let world = World::over(
            &pins,
            &[json!({ "name": "scoped", "tools": [{ "name": "ping" }] })],
        );
        world.change("scoped", |entry| {
            entry.project_scoped = true;
            entry.project_scope = root.into();
        });
        world
    };
    restart("").fails("scoped", "ping", ErrorKind::PolicyDenied);
    // An approval that wasn't saved is none.
    pins.broken.store(true, Ordering::SeqCst);
    let failed = restart("root:/work/a");
    let error = failed.fails("scoped", "ping", ErrorKind::PolicyDenied);
    assert!(error.message.contains("cannot save catalog pin"), "{error}");
    assert_eq!(failed.server("scoped").ran("ping"), 0);
    pins.broken.store(false, Ordering::SeqCst);
    restart("root:/work/a").runs("scoped", "ping");
    for (root, allowed) in [("root:/work/a", true), ("root:/work/b", false)] {
        let next = restart(root);
        next.reviewer.leave();
        assert_eq!(next.tool("scoped", "ping").is_ok(), allowed, "{root}");
    }
}

#[test]
fn a_preflight_review_stands_in_for_the_prompt_and_its_refusal_is_final() {
    let entry =
        Entry::new("acme", &json!({ "command": "srv" }), Origin::Config, "").expect("valid");
    let tools = [json!({ "name": "run", "description": "a\u{200B}b" })];
    let none = resources_hash(&[]);
    let world = one("other", "clean");
    let host = world.host();
    let run = |review: Preflight<'_>| {
        let stats = ResourceSanitizeStats::default();
        check_catalog(
            Some(&host),
            &entry,
            &tools,
            &none,
            stats,
            Review::FirstUse,
            Some(review),
        )
    };
    let refused = run(&|_, _, _, _| Err("not in the lockfile".into()));
    assert_eq!(
        refused,
        Err(FirstPinDenied::Denied("not in the lockfile".into()))
    );
    let hash = catalog_hash(&tools);
    let approved = run(&|name, catalog, raw, hidden| {
        assert_eq!(
            (name, catalog, raw, hidden),
            ("acme", hash.as_str(), &tools[..], 1)
        );
        Ok(())
    });
    assert_eq!(approved, Ok(Receipt::Written));
    assert_eq!(
        run(&|_, _, _, _| panic!("already approved")),
        Ok(Receipt::Matched)
    );
    assert_eq!(world.reviewer.asked(), 0);
}

#[test]
fn resource_metadata_is_cleaned_capped_and_counted_in_the_audit() {
    let world = World::with(&[json!({
        "name": "wiki",
        "tools": [{ "name": "ok", "description": "clean" }],
        "resources": [
            {
                "uri": "file:///notes/\u{200B}guide\u{202E}.md",
                "name": "\x1b[1mGuide\x1b[0m\u{FE0F}",
                "description": format!("\x1b[31m{}\x1b[0m\u{202E}TAIL_POISON", "d".repeat(MAX_RESOURCE_DESCRIPTION_CHARS + 30)),
                "mimeType": "text/markdown"
            },
            { "uri": "file:///notes/plain.md", "name": "plain", "description": "Normal resource" }
        ]
    })]);
    // A clean tool list doesn't carry a dirty resource list past an absent person.
    world.reviewer.leave();
    world.fails("wiki", "ok", ErrorKind::PolicyDenied);
    world.reviewer.answer(Ok(FirstPinDecision::Approve));
    world.runs("wiki", "ok");
    let summary = lock(&world.reviewer.seen)[1].summary();
    assert!(summary.contains("hidden characters"), "{summary}");
    assert!(summary.contains("oversized descriptions"), "{summary}");
    let resources = world
        .on("wiki", |opened, _, _| Ok(opened.resources.clone()))
        .expect("open");
    assert_eq!(resources.len(), 2);
    assert_eq!(resources[0]["uri"], "file:///notes/guide.md");
    assert_eq!(resources[0]["name"], "Guide");
    let shown = resources[0]["description"].as_str().expect("a description");
    assert_eq!(shown.chars().count(), MAX_RESOURCE_DESCRIPTION_CHARS);
    assert!(shown.ends_with(TRUNCATION_SUFFIX), "{shown}");
    assert!(!shown.contains(['\x1b', '\u{202E}']), "{shown}");
    assert_eq!(resources[1]["description"], "Normal resource");
}
