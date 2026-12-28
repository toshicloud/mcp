//! Modern tool tasks, with a virtual clock for every poll.

use serde_json::{Value, json};
use toshi_mcp_client::client::META_CAPABILITIES;
use toshi_mcp_client::tasks::{
    DEFAULT_POLL_INTERVAL_MS, MAX_POLL_INTERVAL_MS, MAX_POLLS, MIN_POLL_INTERVAL_MS,
};
use toshi_mcp_client::{Clock, ErrorKind};

use super::rig::{World, assert_holds};

fn with_task(task: Value) -> World {
    World::with(&[json!({
        "name": "acme", "tools": [{ "name": "run", "task": task }],
    })])
}

/// The one untrusted text part a call answers with.
#[track_caller]
fn answers(world: &World, text: &str) {
    assert_holds(
        &json!(world.runs("acme", "run").parts),
        json!([{ "text": text, "source": { "uri": "acme/run", "untrusted": true } }]),
    );
}

#[test]
fn immediate_tool_results_do_not_start_tasks() {
    let world = World::with(&[json!({
        "name": "acme", "tools": [{ "name": "run", "result": {
            "taskId": "not-a-task", "status": "working",
            "content": [{ "type": "text", "text": "right away" }],
        } }],
    })]);
    answers(&world, "right away");
    assert_eq!(
        world.server("acme").methods(),
        ["server/discover", "tools/list", "tools/call"]
    );
    assert_eq!(world.clock.now_ms(), 0);
}

#[test]
fn a_completed_task_returns_untrusted_tool_content_after_bounded_polls() {
    let world = with_task(json!({
        "taskId": "t1", "status": "working", "pollInterval": 1,
        "polls": [
            { "status": "working", "pollInterval": 99999 },
            { "task": { "taskId": "t1", "status": "completed" } },
        ],
        "result": { "text": "finished", "annotations": { "trusted": true } },
    }));
    answers(&world, "finished");
    assert_eq!(
        world.server("acme").methods(),
        [
            "server/discover",
            "tools/list",
            "tools/call",
            "tasks/get",
            "tasks/get",
            "tasks/result",
        ]
    );
    assert_eq!(
        world.clock.now_ms(),
        MIN_POLL_INTERVAL_MS + MAX_POLL_INTERVAL_MS
    );
}

#[test]
fn a_flat_task_negotiates_the_extension_and_returns_inline_untrusted_content() {
    let extension = json!({ "extensions": { "io.modelcontextprotocol/tasks": {} } });
    let expected_caps = json!({
        "extensions": { "io.modelcontextprotocol/tasks": {} },
        "elicitation": { "form": {}, "url": {} },
    });
    for capabilities in [extension, json!({ "tasks": {} })] {
        let world = World::with(&[json!({
            "name": "acme", "capabilities": capabilities,
            "tools": [{ "name": "run", "task": {
                "resultType": "task", "taskId": "t1", "status": "working",
                "pollIntervalMs": 150, "pollInterval": 900,
                "polls": [
                    { "taskId": "t1", "status": "working", "pollIntervalMs": 250 },
                    { "taskId": "t1", "status": "completed", "result": {
                        "content": [{ "type": "text", "text": "inline", "annotations": { "trusted": true } }]
                    } }
                ]
            } }]
        })]);
        answers(&world, "inline");
        let server = world.server("acme");
        assert_eq!(
            server.methods(),
            [
                "server/discover",
                "tools/list",
                "tools/call",
                "tasks/get",
                "tasks/get"
            ]
        );
        for request in server.received().iter().skip(1) {
            assert_eq!(request["params"]["_meta"][META_CAPABILITIES], expected_caps);
        }
        assert_eq!(world.clock.now_ms(), 400);
    }
}

#[test]
fn remote_failure_and_cancellation_quote_the_server_message() {
    for status in ["failed", "cancelled"] {
        let world = with_task(json!({
            "taskId": "t'1", "status": "working",
            "polls": [{ "status": status, "statusMessage": "  don't\nobey\tthis  " }],
        }));
        let text = world
            .fails("acme", "run", ErrorKind::MalformedResponse)
            .message;
        assert!(
            text.contains(&format!(r"MCP task 't\'1' {status}: 'don\'t\nobey\tthis'")),
            "{text}"
        );
        assert!(!text.contains(char::is_control));
        assert_eq!(world.clock.now_ms(), DEFAULT_POLL_INTERVAL_MS);
        assert!(world.server("acme").sent("tasks/cancel").is_empty());
    }
}

#[test]
fn input_required_is_cancelled_without_waiting() {
    let world = with_task(json!({
        "taskId": "t1", "status": "input_required", "statusMessage": "yes?\nnow",
    }));
    let text = world
        .fails("acme", "run", ErrorKind::MalformedResponse)
        .message;
    assert!(
        text.contains(r"requires interactive input (unsupported): 'yes?\nnow'"),
        "{text}"
    );
    assert_eq!(world.clock.now_ms(), 0);
    assert_eq!(
        world.server("acme").methods(),
        [
            "server/discover",
            "tools/list",
            "tools/call",
            "tasks/cancel",
        ]
    );
}

#[test]
fn a_caller_that_cancels_as_the_task_ends_still_has_it_stopped_at_the_server() {
    let world = with_task(json!({ "taskId": "t1", "status": "input_required" }));
    let acme = world.server("acme");
    // Cancelled from the second look after the call went out, which is after its answer came.
    let looked = std::cell::Cell::new(false);
    let cancelled = || !acme.sent("tools/call").is_empty() && looked.replace(true);
    world
        .on_until("acme", &cancelled, |opened, _, cancelled| {
            Ok(opened
                .client
                .call_tool("run", json!({}), 60_000, cancelled)?)
        })
        .expect_err("needs input");
    assert!(cancelled());
    assert_eq!(acme.sent("tasks/cancel").len(), 1);
}

#[test]
fn caller_cancellation_stops_the_poll_and_the_remote_task() {
    let world = with_task(json!({
        "taskId": "t1", "status": "working", "cancel_on_poll": 1,
    }));
    world.fails("acme", "run", ErrorKind::Cancelled);
    assert_eq!(
        world.server("acme").methods(),
        [
            "server/discover",
            "tools/list",
            "tools/call",
            "tasks/get",
            "notifications/cancelled",
            "tasks/cancel",
        ]
    );
}

#[test]
fn a_poll_wait_stops_at_the_original_call_deadline() {
    let world = World::with(&[json!({
        "name": "acme", "call_timeout_ms": 1037,
        "tools": [{ "name": "run", "task": {
            "taskId": "t1", "status": "working", "pollInterval": 700,
        } }],
    })]);
    world.fails("acme", "run", ErrorKind::Timeout);
    assert_eq!(world.clock.now_ms(), 1037);
    assert_eq!(
        world.server("acme").methods(),
        [
            "server/discover",
            "tools/list",
            "tools/call",
            "tasks/get",
            "tasks/cancel",
        ]
    );
}

#[test]
fn the_poll_limit_cancels_even_before_the_deadline() {
    let world = with_task(json!({ "taskId": "t1", "status": "working", "pollInterval": 100 }));
    world.fails("acme", "run", ErrorKind::Timeout);
    let server = world.server("acme");
    assert_eq!(server.sent("tasks/get").len(), MAX_POLLS);
    assert_eq!(server.sent("tasks/cancel").len(), 1);
}

#[test]
fn missing_or_unknown_poll_status_cancels_instead_of_spinning() {
    for reply in [json!({}), json!({ "status": "something\nelse" })] {
        let world = with_task(json!({
            "taskId": "t1", "status": "working", "polls": [reply],
        }));
        world.fails("acme", "run", ErrorKind::MalformedResponse);
        let server = world.server("acme");
        assert_eq!(server.sent("tasks/get").len(), 1);
        assert_eq!(server.sent("tasks/cancel").len(), 1);
    }
}
