//! Poll a modern MCP tool task under the original tool call's deadline.

use serde_json::{Value, json};

use crate::client::{Client, Failure, POLL_MS};
use crate::names::quoted;

/// Lower bound on the delay between task status requests.
pub const MIN_POLL_INTERVAL_MS: u64 = 100;
/// Upper bound on the delay between task status requests.
pub const MAX_POLL_INTERVAL_MS: u64 = 5_000;
/// Delay when the server does not suggest one.
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 500;
/// Bound the number of status requests even for a long tool deadline.
pub const MAX_POLLS: usize = 120;
const CANCEL_GRACE_MS: u64 = 2_000;
const MAX_STATUS_MSG_CHARS: usize = 256;

pub(crate) struct TaskState {
    task_id: String,
    status: String,
    poll_interval_ms: u64,
    status_message: Option<String>,
    inline_result: Option<Value>,
}

impl TaskState {
    fn parse(task: &Value, previous_id: Option<&str>) -> Option<Self> {
        let task_id = match task.get("taskId") {
            Some(id) => id.as_str()?,
            None => previous_id?,
        };
        let status = task.get("status")?.as_str()?;
        if task_id.is_empty() || status.is_empty() {
            return None;
        }
        let poll_interval_ms = task
            .get("pollIntervalMs")
            .and_then(Value::as_u64)
            .or_else(|| task.get("pollInterval").and_then(Value::as_u64))
            .unwrap_or(DEFAULT_POLL_INTERVAL_MS)
            .clamp(MIN_POLL_INTERVAL_MS, MAX_POLL_INTERVAL_MS);
        let status_message = task
            .get("statusMessage")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(MAX_STATUS_MSG_CHARS).collect());
        Some(Self {
            task_id: task_id.to_owned(),
            status: status.to_owned(),
            poll_interval_ms,
            status_message,
            inline_result: inline_result(task),
        })
    }

    fn message_suffix(&self) -> String {
        self.status_message
            .as_deref()
            .map(|msg| format!(": {}", quoted(msg)))
            .unwrap_or_default()
    }
}

fn inline_result(value: &Value) -> Option<Value> {
    value.get("result").filter(|v| v.is_object()).cloned()
}

/// Only an explicit task discriminator or envelope starts polling.
pub(crate) fn extract_task(value: &Value) -> Option<TaskState> {
    let task = if value.get("resultType").and_then(Value::as_str) == Some("task") {
        value
    } else {
        value.get("task")?
    };
    TaskState::parse(task, None)
}

fn parse_poll_response(answer: &Value, id: &str) -> Option<TaskState> {
    let Some(task) = answer.get("task") else {
        return TaskState::parse(answer, Some(id));
    };
    let mut state = TaskState::parse(task, Some(id))?;
    state.inline_result = state.inline_result.or_else(|| inline_result(answer));
    Some(state)
}

/// Tell the server to stop the task, waiting a short grace for its answer. The caller's own cancel doesn't stop this:
/// a request already cancelled is never sent, and the task would run on.
fn best_effort_cancel(client: &mut Client, task_id: &str) {
    // Disarm elicitation before cancelling so a server cannot open prompts during `tasks/cancel`.
    client.disarm_elicitation();
    let grace = client.clock().now_ms().saturating_add(CANCEL_GRACE_MS);
    let params = json!({ "taskId": task_id });
    let _ = client.request("tasks/cancel", params, grace, &|| false);
}

fn poll(
    client: &mut Client,
    state: &TaskState,
    deadline: u64,
    cancelled: &dyn Fn() -> bool,
) -> Result<Value, Failure> {
    let mut remaining = state.poll_interval_ms;
    loop {
        if cancelled() {
            return Err(Failure::Cancelled);
        }
        let now = client.clock().now_ms();
        if now >= deadline {
            return Err(Failure::Timeout);
        }
        if remaining == 0 {
            break;
        }
        let slice = remaining.min(POLL_MS).min(deadline.saturating_sub(now));
        client.clock().sleep_ms(slice);
        remaining -= slice;
    }
    client.request(
        "tasks/get",
        json!({ "taskId": state.task_id }),
        deadline,
        cancelled,
    )
}

pub(crate) fn await_task(
    client: &mut Client,
    initial: TaskState,
    deadline: u64,
    cancelled: &dyn Fn() -> bool,
) -> Result<Value, Failure> {
    let mut state = initial;
    let mut polls = 0;
    loop {
        let id = &state.task_id;
        match state.status.as_str() {
            "completed" => {
                if let Some(result) = state.inline_result {
                    return Ok(result);
                }
                return client.request(
                    "tasks/result",
                    json!({ "taskId": id }),
                    deadline,
                    cancelled,
                );
            }
            "failed" | "cancelled" => {
                return Err(Failure::Protocol(format!(
                    "MCP task {} {}{}",
                    quoted(id),
                    state.status,
                    state.message_suffix()
                )));
            }
            "input_required" => {
                best_effort_cancel(client, id);
                return Err(Failure::Protocol(format!(
                    "MCP task {} requires interactive input (unsupported){}",
                    quoted(id),
                    state.message_suffix()
                )));
            }
            "working" => {
                if polls >= MAX_POLLS {
                    best_effort_cancel(client, id);
                    return Err(Failure::Timeout);
                }
                let answer = match poll(client, &state, deadline, cancelled) {
                    Ok(answer) => answer,
                    Err(Failure::Cancelled) => {
                        best_effort_cancel(client, id);
                        return Err(Failure::Cancelled);
                    }
                    Err(Failure::Timeout) => {
                        best_effort_cancel(client, id);
                        return Err(Failure::Timeout);
                    }
                    Err(other) => return Err(other),
                };
                polls += 1;
                let Some(next) = parse_poll_response(&answer, id) else {
                    best_effort_cancel(client, id);
                    return Err(Failure::Protocol(format!(
                        "MCP task {} returned an invalid task status",
                        quoted(id)
                    )));
                };
                state = next;
            }
            other => {
                best_effort_cancel(client, id);
                return Err(Failure::Protocol(format!(
                    "MCP task {} returned unexpected status {}",
                    quoted(id),
                    quoted(other)
                )));
            }
        }
    }
}
