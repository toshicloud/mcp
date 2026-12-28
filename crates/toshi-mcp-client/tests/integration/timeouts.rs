//! Time: a call's and a connect's deadlines, and a caller's cancel. Every clock here is the rig's: only the tests and
//! the fake servers move it.

use serde_json::json;
use toshi_mcp_client::entry::DEFAULT_TIMEOUT_MS;
use toshi_mcp_client::{Clock, ErrorKind};

use super::rig::{World, assert_holds};

#[test]
fn a_hung_call_is_cut_off_and_cancelled_at_its_server() {
    let world = World::with(&[
        json!({ "name": "acme", "tools": [{ "name": "hang", "takes_ms": 61000 }, { "name": "quick", "takes_ms": 59000 }] }),
    ]);
    let acme = world.server("acme");
    let error = world.fails("acme", "hang", ErrorKind::Timeout);
    assert_eq!(error.message, "it timed out");
    assert_eq!((acme.ran("hang"), acme.cancelled("hang")), (1, true));
    assert_holds(
        &json!(acme.sent("notifications/cancelled")),
        json!([{ "params": { "requestId": 3, "reason": "timed out" } }]),
    );
    assert_eq!(world.clock.now_ms(), DEFAULT_TIMEOUT_MS);
    // Twin: a call that answers inside the deadline succeeds.
    world.runs("acme", "quick");
    assert_eq!((acme.ran("quick"), acme.cancelled("quick")), (1, false));
}

#[test]
fn a_hung_connect_is_cut_off() {
    let world = World::with(&[
        json!({ "name": "hung", "connect_ms": 61000, "tools": [{ "name": "x" }] }),
        json!({ "name": "fine", "connect_ms": 59000, "tools": [{ "name": "x" }] }),
        json!({ "name": "slow", "connect_ms": 70000, "connect_timeout_ms": 90000, "tools": [{ "name": "x" }] }),
    ]);
    world.fails("hung", "x", ErrorKind::Timeout);
    // The hung start was given up on at the server, and its transport closed.
    let hung = world.server("hung");
    assert_eq!(hung.ran("x"), 0);
    assert_holds(
        &hung.sent("notifications/cancelled")[0],
        json!({ "params": { "requestId": 1, "reason": "timed out" } }),
    );
    assert_eq!((hung.opened(), hung.closed()), (1, 1));
    world.runs("fine", "x");
    world.runs("slow", "x");
}

#[test]
fn a_server_sets_its_own_timeouts() {
    let world = World::with(&[
        json!({ "name": "acme", "call_timeout_ms": 120000, "tools": [{ "name": "long", "takes_ms": 70000 }] }),
        json!({ "name": "tight", "call_timeout_ms": 1000, "tools": [{ "name": "slow", "takes_ms": 2000 }] }),
    ]);
    world.runs("acme", "long");
    let (acme, tight) = (world.server("acme"), world.server("tight"));
    assert_eq!((acme.ran("long"), acme.cancelled("long")), (1, false));
    let before = world.clock.now_ms();
    world.fails("tight", "slow", ErrorKind::Timeout);
    assert_eq!(world.clock.now_ms(), before + 1000);
    assert_eq!((tight.ran("slow"), tight.cancelled("slow")), (1, true));
}

#[test]
fn progress_does_not_reset_the_clock() {
    let world = World::with(&[json!({ "name": "acme", "tools": [
        { "name": "chatty", "takes_ms": 70000, "progress_ms": [10000, 20000, 30000, 40000, 50000, 60000] },
        { "name": "short", "takes_ms": 30000, "progress_ms": [10000, 20000] },
    ] })]);
    let acme = world.server("acme");
    world.fails("acme", "chatty", ErrorKind::Timeout);
    assert_eq!(world.clock.now_ms(), DEFAULT_TIMEOUT_MS);
    assert_eq!((acme.ran("chatty"), acme.cancelled("chatty")), (1, true));
    world.runs("acme", "short");
    assert_eq!((acme.ran("short"), acme.cancelled("short")), (1, false));
}

#[test]
fn a_call_cancelled_before_its_server_starts_runs_nothing_and_leaves_nothing_open() {
    let world = World::with(&[json!({ "name": "acme", "tools": [{ "name": "x" }] })]);
    let error = world
        .on_until("acme", &|| true, |_, _, _| Ok(()))
        .expect_err("cancelled");
    assert_eq!(error.kind, ErrorKind::Cancelled);
    let acme = world.server("acme");
    assert_eq!((acme.ran("x"), acme.opened(), acme.closed()), (0, 1, 1));
    // Twin: the next call starts the server at once.
    world.runs("acme", "x");
    assert_eq!(world.connector.connects("acme"), 2);
}

#[test]
fn a_call_already_cancelled_or_past_its_deadline_is_never_sent() {
    let world = World::with(&[json!({ "name": "acme", "tools": [{ "name": "x" }] })]);
    world.runs("acme", "x");
    let acme = world.server("acme");
    let before = acme.received();
    for (is_cancelled, time_left, kind) in [
        (true, 60_000, ErrorKind::Cancelled),
        (false, 0, ErrorKind::Timeout),
    ] {
        let deadline = world.clock.now_ms() + time_left;
        let error = world
            .on_until("acme", &|| is_cancelled, |opened, _, cancelled| {
                Ok(opened
                    .client
                    .call_tool("x", json!({}), deadline, cancelled)?)
            })
            .expect_err("already over");
        assert_eq!(error.kind, kind);
        assert_eq!(acme.received(), before, "{kind:?}: nothing is sent");
    }
    // Twin: the next call runs on the same connection.
    world.runs("acme", "x");
    assert_eq!((acme.ran("x"), acme.opened()), (2, 1));
}

#[test]
fn a_call_its_caller_cancels_while_it_runs_is_cancelled_at_the_server() {
    let world = World::with(&[
        json!({ "name": "acme", "tools": [{ "name": "slow", "takes_ms": 1000, "cancels": true }, { "name": "x" }] }),
    ]);
    world.fails("acme", "slow", ErrorKind::Cancelled);
    let acme = world.server("acme");
    assert!(acme.cancelled("slow"));
    assert_holds(
        &json!(acme.sent("notifications/cancelled")),
        json!([{ "params": { "requestId": 3, "reason": "cancelled" } }]),
    );
    // Twin: the next call runs on the same connection.
    world.runs("acme", "x");
    assert_eq!(world.connector.connects("acme"), 1);
}
