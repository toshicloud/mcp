//! The rig: a [`FakeClock`], fake MCP servers ([`FakeServer`]) behind a [`FakeConnector`], in-memory seams, and a
//! [`World`] that uses them as an embedder does: it opens a client on first use, lists its catalog, has it approved,
//! and calls its tools.
//!
//! A fake server is written as JSON: `name`, the entry's own fields (`command`, `env`, `call_timeout_ms`, ...), and what
//! the server does. Each tool may carry `takes_ms` (when its
//! answer comes), `progress_ms` (when a progress notification comes), `result` (the shorthand
//! `{text, structuredContent, meta, annotations}`, or a raw MCP result), `error` (an error answer), `sends` (messages
//! sent before the answer; `{"$unreadable": why}` is bytes that aren't JSON), `drops` (the connection closes) and
//! `cancels` (the caller cancels while it runs). A `task` holds the initial task fields, scripted `polls` replies,
//! an optional one-based `cancel_on_poll` and the final `result`. The server may carry `connect_ms` (first answer),
//! `handshake` (`legacy`, or `unsupported` with `supported`), `chooses` (the version a legacy server picks),
//! `resources`, `contents` (by uri), `instructions` and `page_size`.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::{Map, Value, json};
use toshi_mcp_client::client::MODERN;
use toshi_mcp_client::first_pin::{FirstPinDenied, Receipt, Review, check_catalog};
use toshi_mcp_client::pin::{resources_hash, sanitize_resources};
use toshi_mcp_client::result::{Normalized, tool_result};
use toshi_mcp_client::{
    Client, ClientHost, Clock, Connector, ElicitationAnswer, ElicitationHandler, ElicitationPrompt,
    Entry, ErrorKind, FirstPinDecision, FirstPinHandler, FirstPinPrompt, FirstPinReply, McpError,
    Origin, PinStore, Received, StoredPin, Transport,
};

/// The entry fields a fake server's JSON carries into its entry.
const ENTRY_KEYS: [&str; 11] = [
    "transport",
    "command",
    "args",
    "env",
    "url",
    "headers",
    "codemode",
    "scope",
    "disabled_tools",
    "call_timeout_ms",
    "connect_timeout_ms",
];
/// The keys of a listed tool only the fake server reads.
const FAKE_KEYS: [&str; 8] = [
    "takes_ms",
    "progress_ms",
    "result",
    "error",
    "sends",
    "drops",
    "cancels",
    "task",
];

pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A clock that moves only when a test or a fake server moves it.
#[derive(Clone, Default)]
pub struct FakeClock(Arc<AtomicU64>);

impl FakeClock {
    /// Move the time on by `ms`.
    pub fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }

    fn reach(&self, at: u64) {
        self.0.fetch_max(at, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    fn sleep_ms(&self, ms: u64) {
        self.advance(ms);
    }
}

/// What one fake server saw.
#[derive(Default)]
struct Record {
    received: Vec<Value>,
    ran: HashMap<String, usize>,
    cancelled: Vec<String>,
    versions: Vec<(Option<String>, bool)>,
    opened: usize,
    closed: usize,
}

/// The cancel flag of the call in flight, which a tool marked `cancels` sets.
type CancelSlot = Arc<Mutex<Option<Arc<AtomicBool>>>>;

/// One fake MCP server: its `$server` spec and what it saw.
pub struct FakeServer {
    spec: Value,
    record: Mutex<Record>,
    cancel: CancelSlot,
    /// Fields a tool is listed with from now on, by tool name: a server that changes a tool mid-session.
    rewrites: Mutex<HashMap<String, Value>>,
}

impl FakeServer {
    fn new(spec: Value, cancel: CancelSlot) -> FakeServer {
        FakeServer {
            spec,
            record: Mutex::new(Record::default()),
            cancel,
            rewrites: Mutex::new(HashMap::new()),
        }
    }

    /// How many times `tool` ran.
    pub fn ran(&self, tool: &str) -> usize {
        lock(&self.record).ran.get(tool).copied().unwrap_or(0)
    }

    /// Whether the client cancelled a call of `tool`.
    pub fn cancelled(&self, tool: &str) -> bool {
        lock(&self.record)
            .cancelled
            .iter()
            .any(|cancelled| cancelled == tool)
    }

    /// Every message the client sent, in order.
    pub fn received(&self) -> Vec<Value> {
        lock(&self.record).received.clone()
    }

    /// The method of every request and notification the client sent, in order.
    pub fn methods(&self) -> Vec<String> {
        self.received()
            .iter()
            .filter_map(|message| Some(message.get("method")?.as_str()?.to_string()))
            .collect()
    }

    /// The answers the client sent to the server's own requests, in order.
    pub fn answers(&self) -> Vec<Value> {
        self.received()
            .into_iter()
            .filter(|message| message.get("method").is_none())
            .collect()
    }

    /// Every message whose method is `method`.
    pub fn sent(&self, method: &str) -> Vec<Value> {
        self.received()
            .into_iter()
            .filter(|message| message["method"] == method)
            .collect()
    }

    /// The versions the client set on its transports, in order.
    pub fn versions(&self) -> Vec<(Option<String>, bool)> {
        lock(&self.record).versions.clone()
    }

    /// How many transports to it opened.
    pub fn opened(&self) -> usize {
        lock(&self.record).opened
    }

    /// How many of them closed.
    pub fn closed(&self) -> usize {
        lock(&self.record).closed
    }

    fn tools(&self) -> Vec<Value> {
        self.spec
            .get("tools")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    }

    fn tool(&self, name: &str) -> Option<Value> {
        self.tools().into_iter().find(|tool| tool["name"] == name)
    }

    /// From now on `tool` is listed with `fields` over what it was listed with: a schema changed mid-session.
    pub fn rewrite(&self, tool: &str, fields: Value) {
        lock(&self.rewrites).insert(tool.to_string(), fields);
    }

    fn listed(&self) -> Vec<Value> {
        self.tools()
            .into_iter()
            .map(|mut tool| {
                if let Some(tool) = tool.as_object_mut() {
                    for key in FAKE_KEYS {
                        tool.remove(key);
                    }
                    let name = tool
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    if let Some(fields) = lock(&self.rewrites).get(&name).and_then(Value::as_object)
                    {
                        tool.extend(fields.clone());
                    }
                }
                tool
            })
            .collect()
    }

    fn capabilities(&self) -> Value {
        let mut capabilities = json!({ "tools": { "listChanged": true } });
        if self.spec.get("resources").is_some() {
            capabilities["resources"] = json!({});
        }
        if let Some(extra) = self.spec["capabilities"].as_object() {
            for (key, value) in extra {
                capabilities[key] = value.clone();
            }
        }
        capabilities
    }
}

/// A client runs one call at a time. An exhausted script keeps reporting the initial state.
struct FakeTask {
    initial: Value,
    script: Value,
    polls: usize,
}

impl FakeTask {
    fn new(script: &Value) -> Self {
        let mut initial = script.clone();
        if let Some(fields) = initial.as_object_mut() {
            for key in ["polls", "cancel_on_poll", "result"] {
                fields.remove(key);
            }
        }
        Self {
            initial,
            script: script.clone(),
            polls: 0,
        }
    }

    fn get(&mut self, cancel: &CancelSlot) -> Value {
        let answer = self.script["polls"]
            .get(self.polls)
            .unwrap_or(&self.initial);
        self.polls += 1;
        if self.script["cancel_on_poll"] == self.polls
            && let Some(flag) = lock(cancel).as_ref()
        {
            flag.store(true, Ordering::SeqCst);
        }
        answer.clone()
    }
}

/// The fixtures' result shorthand as an MCP `tools/call` result; a raw result as it is.
fn result_of(tool: &Value) -> Value {
    let name = tool["name"].as_str().unwrap_or_default();
    match tool.get("result") {
        None => json!({ "content": [{ "type": "text", "text": format!("ran {name}") }] }),
        Some(short) if short.get("text").is_some() => {
            let mut item = json!({ "type": "text", "text": short["text"] });
            if let Some(annotations) = short.get("annotations") {
                item["annotations"] = annotations.clone();
            }
            let mut result = json!({ "content": [item] });
            if let Some(structured) = short.get("structuredContent") {
                result["structuredContent"] = structured.clone();
            }
            if let Some(meta) = short.get("meta") {
                result["_meta"] = meta.clone();
            }
            result
        }
        Some(raw) => raw.clone(),
    }
}

/// One message queued to come back: when, in what order, and the request it answers.
struct Queued {
    due: u64,
    seq: usize,
    message: Value,
    answers: Option<i64>,
}

/// A transport to one fake server, on the fake clock: an answer is due at a time, and a wait moves the clock to
/// the first message due by its end, or to its end.
struct FakeTransport {
    server: Arc<FakeServer>,
    clock: FakeClock,
    queue: Vec<Queued>,
    seq: usize,
    pending: HashMap<i64, String>,
    task: Option<FakeTask>,
    first: bool,
    dropped: bool,
}

impl FakeTransport {
    fn push(&mut self, delay: u64, message: Value, answers: Option<i64>) {
        self.seq += 1;
        let due = self.clock.now_ms().saturating_add(delay);
        self.queue.push(Queued {
            due,
            seq: self.seq,
            message,
            answers,
        });
    }

    fn request(&mut self, id: i64, method: &str, params: &Value) {
        let server = Arc::clone(&self.server);
        let spec = &server.spec;
        let delay = if std::mem::take(&mut self.first) {
            spec["connect_ms"].as_u64().unwrap_or(0)
        } else {
            0
        };
        let ok = |result: Value| json!({ "jsonrpc": "2.0", "id": id, "result": result });
        let fail = |code: i64, message: &str, data: Value| {
            let mut error = json!({ "code": code, "message": message });
            if !data.is_null() {
                error["data"] = data;
            }
            json!({ "jsonrpc": "2.0", "id": id, "error": error })
        };
        let info = json!({ "name": "fake", "version": "1" });
        let answer = match method {
            "server/discover" => match spec["handshake"].as_str() {
                Some("legacy") => fail(-32601, "method not found", Value::Null),
                Some("unsupported") => fail(
                    -32022,
                    "unsupported protocol version",
                    json!({ "supported": spec["supported"] }),
                ),
                _ => {
                    let mut result = json!({ "supportedVersions": [MODERN], "capabilities": server.capabilities(), "serverInfo": info });
                    if let Some(instructions) = spec.get("instructions") {
                        result["instructions"] = instructions.clone();
                    }
                    ok(result)
                }
            },
            "initialize" => {
                let chosen = spec
                    .get("chooses")
                    .cloned()
                    .unwrap_or_else(|| params["protocolVersion"].clone());
                ok(
                    json!({ "protocolVersion": chosen, "capabilities": server.capabilities(), "serverInfo": info }),
                )
            }
            "tools/list" => {
                let listed = server.listed();
                match spec["page_size"]
                    .as_u64()
                    .and_then(|size| usize::try_from(size).ok())
                {
                    Some(size) => {
                        let from: usize = params["cursor"]
                            .as_str()
                            .and_then(|cursor| cursor.parse().ok())
                            .unwrap_or(0);
                        let page: Vec<Value> =
                            listed.iter().skip(from).take(size).cloned().collect();
                        let mut result = json!({ "tools": page });
                        if from + size < listed.len() {
                            result["nextCursor"] = json!((from + size).to_string());
                        }
                        ok(result)
                    }
                    None => ok(json!({ "tools": listed })),
                }
            }
            "resources/list" => ok(json!({ "resources": spec["resources"] })),
            "resources/read" => {
                let uri = params["uri"].as_str().unwrap_or_default();
                match spec["contents"].get(uri) {
                    Some(contents) => ok(json!({ "contents": contents })),
                    None => fail(-32002, "resource not found", Value::Null),
                }
            }
            "tools/call" => return self.call(id, params),
            "tasks/get" | "tasks/result" | "tasks/cancel" => {
                let task = self.task.as_mut().expect("a tool started a task");
                assert_eq!(params["taskId"], task.initial["taskId"]);
                match method {
                    "tasks/get" => ok(task.get(&server.cancel)),
                    "tasks/result" => ok(result_of(&task.script)),
                    _ => ok(json!({ "status": "cancelled" })),
                }
            }
            "ping" => ok(json!({})),
            _ => fail(-32601, "method not found", Value::Null),
        };
        self.push(delay, answer, Some(id));
    }

    fn call(&mut self, id: i64, params: &Value) {
        let name = params["name"].as_str().unwrap_or_default().to_string();
        let Some(tool) = self.server.tool(&name) else {
            let answer = json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32602, "message": "unknown tool" } });
            return self.push(0, answer, Some(id));
        };
        *lock(&self.server.record)
            .ran
            .entry(name.clone())
            .or_default() += 1;
        if tool["drops"] == true {
            self.dropped = true;
            return;
        }
        if tool["cancels"] == true
            && let Some(flag) = lock(&self.server.cancel).as_ref()
        {
            flag.store(true, Ordering::SeqCst);
        }
        for sent in tool["sends"].as_array().into_iter().flatten() {
            self.push(0, sent.clone(), None);
        }
        for at in tool["progress_ms"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_u64)
        {
            let progress = json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": { "progressToken": id, "progress": at },
            });
            self.push(at, progress, None);
        }
        let answer = match tool.get("error") {
            Some(error) => json!({ "jsonrpc": "2.0", "id": id, "error": error }),
            None if tool.get("task").is_some() => {
                let task = FakeTask::new(&tool["task"]);
                let result = if task.initial["resultType"] == "task" {
                    task.initial.clone()
                } else {
                    json!({ "task": task.initial })
                };
                self.task = Some(task);
                json!({ "jsonrpc": "2.0", "id": id, "result": result })
            }
            None => json!({ "jsonrpc": "2.0", "id": id, "result": result_of(&tool) }),
        };
        self.pending.insert(id, name);
        self.push(tool["takes_ms"].as_u64().unwrap_or(0), answer, Some(id));
    }
}

impl Transport for FakeTransport {
    fn send(&mut self, message: &Value, _host: Option<&ClientHost>) -> Result<(), String> {
        lock(&self.server.record).received.push(message.clone());
        if self.dropped {
            return Err("the server is gone".to_string());
        }
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        match (
            message.get("method").and_then(Value::as_str),
            message.get("id").and_then(Value::as_i64),
        ) {
            (Some(method), Some(id)) => self.request(id, method, &params),
            (Some("notifications/cancelled"), None) => {
                let asked = params["requestId"].as_i64();
                if let Some(tool) = asked.and_then(|asked| self.pending.remove(&asked)) {
                    lock(&self.server.record).cancelled.push(tool);
                }
                self.queue
                    .retain(|queued| queued.answers.is_none() || queued.answers != asked);
            }
            _ => {}
        }
        Ok(())
    }

    fn receive(&mut self, until_ms: u64) -> Received {
        if self.dropped {
            return Received::Closed("the server went away".to_string());
        }
        self.queue.sort_by_key(|queued| (queued.due, queued.seq));
        if self
            .queue
            .first()
            .is_some_and(|queued| queued.due <= until_ms)
        {
            let queued = self.queue.remove(0);
            self.clock.reach(queued.due);
            if let Some(id) = queued.answers {
                self.pending.remove(&id);
            }
            if let Some(why) = queued.message.get("$unreadable").and_then(Value::as_str) {
                return Received::Unreadable(why.to_string());
            }
            return Received::Message(queued.message);
        }
        self.clock.reach(until_ms);
        Received::Timeout
    }

    fn set_version(&mut self, version: Option<&str>, sessions: bool) {
        lock(&self.server.record)
            .versions
            .push((version.map(str::to_string), sessions));
    }

    fn close(&mut self, _host: Option<&ClientHost>) {
        lock(&self.server.record).closed += 1;
    }
}

/// Opens a [`FakeTransport`] to the fake server at an entry's `command` (or `url`), and records each connect.
pub struct FakeConnector {
    clock: FakeClock,
    servers: Mutex<HashMap<String, Arc<FakeServer>>>,
    /// The servers each connect opened, in order.
    opened: Mutex<Vec<String>>,
}

impl FakeConnector {
    fn new(clock: FakeClock) -> FakeConnector {
        FakeConnector {
            clock,
            servers: Mutex::new(HashMap::new()),
            opened: Mutex::new(Vec::new()),
        }
    }

    fn serve(&self, address: &str, server: Arc<FakeServer>) {
        lock(&self.servers).insert(address.to_string(), server);
    }

    /// How many connects server `name` got.
    pub fn connects(&self, name: &str) -> usize {
        lock(&self.opened)
            .iter()
            .filter(|server| *server == name)
            .count()
    }
}

impl Connector for FakeConnector {
    fn connect(&self, entry: &Entry) -> Result<Box<dyn Transport>, String> {
        lock(&self.opened).push(entry.name.clone());
        let address = if entry.config.command.is_empty() {
            &entry.config.url
        } else {
            &entry.config.command
        };
        let server = lock(&self.servers)
            .get(address)
            .cloned()
            .ok_or_else(|| format!("nothing listens at {address}"))?;
        lock(&server.record).opened += 1;
        let first = true;
        Ok(Box::new(FakeTransport {
            server,
            clock: self.clock.clone(),
            queue: Vec::new(),
            seq: 0,
            pending: HashMap::new(),
            task: None,
            first,
            dropped: false,
        }))
    }
}

/// Receipts in memory, which outlive every [`World`] a clone is given to.
#[derive(Clone, Default)]
pub struct MemoryPins {
    pins: Arc<Mutex<HashMap<String, StoredPin>>>,
    /// Every write fails from now on.
    pub broken: Arc<AtomicBool>,
}

impl PinStore for MemoryPins {
    fn get(&self, key: &str) -> Result<Option<StoredPin>, McpError> {
        Ok(lock(&self.pins).get(key).cloned())
    }

    fn put(&self, key: &str, value: &Value, if_version: Option<i64>) -> Result<(), McpError> {
        let mut pins = lock(&self.pins);
        let at = pins.get(key).map(|pin| pin.version);
        if at != if_version || self.broken.load(Ordering::SeqCst) {
            return Err(McpError::new(ErrorKind::Conflict, "the pin moved on"));
        }
        let version = at.unwrap_or(0) + 1;
        pins.insert(
            key.to_owned(),
            StoredPin {
                value: value.clone(),
                version,
            },
        );
        Ok(())
    }
}

/// A person at the first-pin prompt, who does `answer` and is shown `seen`.
pub struct Reviewer {
    answer: Mutex<Result<FirstPinDecision, McpError>>,
    pub seen: Mutex<Vec<FirstPinPrompt>>,
    pub unattended: AtomicBool,
}

impl Default for Reviewer {
    fn default() -> Reviewer {
        Reviewer {
            answer: Mutex::new(Ok(FirstPinDecision::Approve)),
            seen: Mutex::default(),
            unattended: AtomicBool::new(false),
        }
    }
}

impl Reviewer {
    pub fn answer(&self, answer: Result<FirstPinDecision, McpError>) {
        *lock(&self.answer) = answer;
    }

    /// Nobody is attached.
    pub fn leave(&self) {
        self.answer(Err(McpError::new(
            ErrorKind::NoClient,
            "no client attached",
        )));
    }

    pub fn asked(&self) -> usize {
        lock(&self.seen).len()
    }
}

impl FirstPinHandler for Reviewer {
    fn review(&self, prompt: &FirstPinPrompt) -> Result<FirstPinReply, McpError> {
        lock(&self.seen).push(prompt.clone());
        lock(&self.answer).clone().map(|decision| FirstPinReply {
            prompt_id: prompt.id.clone(),
            decision,
        })
    }

    fn unattended(&self) -> Result<bool, McpError> {
        Ok(self.unattended.load(Ordering::SeqCst))
    }
}

/// A person at a server's own prompts, who gives `answers` in turn and is shown `seen`.
#[derive(Default)]
pub struct Person {
    answers: Mutex<VecDeque<Result<ElicitationAnswer, McpError>>>,
    pub seen: Mutex<Vec<ElicitationPrompt>>,
}

impl Person {
    pub fn answers(&self, answers: impl IntoIterator<Item = Result<ElicitationAnswer, McpError>>) {
        lock(&self.answers).extend(answers);
    }

    pub fn asked(&self) -> usize {
        lock(&self.seen).len()
    }
}

impl ElicitationHandler for Person {
    fn elicit(&self, prompt: &ElicitationPrompt) -> Result<ElicitationAnswer, McpError> {
        lock(&self.seen).push(prompt.clone());
        lock(&self.answers)
            .pop_front()
            .unwrap_or_else(|| panic!("no answer for {prompt:?}"))
    }
}

/// One open server: its client, and what it listed.
pub struct Opened {
    pub client: Client,
    pub tools: Vec<Value>,
    pub resources: Vec<Value>,
}

/// Open `entry` through `connector` for a call lent `host`, list its catalog and have it approved: what an embedder
/// does before it shows a server's tools.
pub fn open(
    entry: &Entry,
    connector: &dyn Connector,
    clock: &Arc<dyn Clock>,
    host: &ClientHost,
    review: Review,
    cancelled: &dyn Fn() -> bool,
) -> Result<(Opened, Receipt), McpError> {
    let deadline = clock.now_ms() + entry.connect_timeout_ms();
    let transport = connector
        .connect(entry)
        .map_err(|why| McpError::new(ErrorKind::Unreachable, why))?;
    let mut client = Client::open_for_server(
        &entry.name,
        transport,
        Arc::clone(clock),
        deadline,
        cancelled,
        Some(host),
    )?;
    let listed = client
        .list_tools(deadline, cancelled)
        .and_then(|tools| Ok((tools, client.list_resources(deadline, cancelled)?)))
        .map_err(McpError::from)
        .and_then(|(tools, mut resources)| {
            let hash = resources_hash(&resources);
            let stats = sanitize_resources(&mut resources);
            let receipt = check_catalog(Some(host), entry, &tools, &hash, stats, review, None)
                .map_err(|denied: FirstPinDenied| McpError::from(denied))?;
            Ok((tools, resources, hash, receipt))
        });
    match listed {
        Ok((tools, resources, hash, receipt)) => {
            client.bind_renewal_pin(entry, &tools, &hash);
            let opened = Opened {
                client,
                tools,
                resources,
            };
            Ok((opened, receipt))
        }
        Err(error) => {
            client.close(Some(host));
            Err(error)
        }
    }
}

struct Slot {
    entry: Entry,
    server: Arc<FakeServer>,
    opened: Option<Opened>,
}

/// Fake servers, each with an entry, and one person at every prompt.
pub struct World {
    pub clock: FakeClock,
    pub connector: FakeConnector,
    pub pins: MemoryPins,
    pub reviewer: Arc<Reviewer>,
    pub person: Arc<Person>,
    slots: Mutex<HashMap<String, Slot>>,
    cancel: CancelSlot,
}

impl World {
    /// `servers`, over an empty pin store, with a reviewer who approves.
    pub fn with(servers: &[Value]) -> World {
        World::over(&MemoryPins::default(), servers)
    }

    /// `servers`, over `pins`: a process started again with the same store.
    pub fn over(pins: &MemoryPins, servers: &[Value]) -> World {
        let clock = FakeClock::default();
        let world = World {
            connector: FakeConnector::new(clock.clone()),
            clock,
            pins: pins.clone(),
            reviewer: Arc::default(),
            person: Arc::default(),
            slots: Mutex::default(),
            cancel: CancelSlot::default(),
        };
        for spec in servers {
            world.add(spec.clone());
        }
        world
    }

    /// Serve `spec` at its entry's address; one naming no transport, command or url runs at a command of its own.
    fn add(&self, spec: Value) {
        let name = spec["name"].as_str().expect("a name").to_string();
        let mut fields = Map::new();
        for key in ENTRY_KEYS {
            if let Some(value) = spec.get(key) {
                fields.insert(key.to_string(), value.clone());
            }
        }
        if !["transport", "command", "url"]
            .iter()
            .any(|key| fields.contains_key(*key))
        {
            fields.insert("command".to_string(), json!(format!("{name}-mcp")));
        }
        let entry = Entry::new(&name, &Value::Object(fields), Origin::Config, "")
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let address = if entry.config.command.is_empty() {
            &entry.config.url
        } else {
            &entry.config.command
        };
        let server = Arc::new(FakeServer::new(spec, Arc::clone(&self.cancel)));
        self.connector.serve(address, Arc::clone(&server));
        lock(&self.slots).insert(
            name,
            Slot {
                entry,
                server,
                opened: None,
            },
        );
    }

    /// Change server `name`'s entry before it is next opened.
    pub fn change(&self, name: &str, change: impl FnOnce(&mut Entry)) {
        change(&mut lock(&self.slots).get_mut(name).expect("a server").entry);
    }

    pub fn entry(&self, name: &str) -> Entry {
        lock(&self.slots)[name].entry.clone()
    }

    pub fn server(&self, name: &str) -> Arc<FakeServer> {
        Arc::clone(&lock(&self.slots)[name].server)
    }

    /// What this world lends a call.
    pub fn host(&self) -> ClientHost {
        ClientHost::new()
            .with_elicitation(Arc::clone(&self.person) as Arc<dyn ElicitationHandler>)
            .with_pins(Arc::new(self.pins.clone()))
            .with_first_pin(Arc::clone(&self.reviewer) as Arc<dyn FirstPinHandler>)
    }

    /// Run `run` on server `name`, opened when it isn't. A connection that closed is dropped, so the next call opens
    /// another.
    pub fn on<T>(
        &self,
        name: &str,
        run: impl FnOnce(&mut Opened, &Entry, &dyn Fn() -> bool) -> Result<T, McpError>,
    ) -> Result<T, McpError> {
        let flag = Arc::new(AtomicBool::new(false));
        *lock(&self.cancel) = Some(Arc::clone(&flag));
        self.on_until(name, &|| flag.load(Ordering::SeqCst), run)
    }

    pub fn on_until<T>(
        &self,
        name: &str,
        cancelled: &dyn Fn() -> bool,
        run: impl FnOnce(&mut Opened, &Entry, &dyn Fn() -> bool) -> Result<T, McpError>,
    ) -> Result<T, McpError> {
        let mut slots = lock(&self.slots);
        let slot = slots.get_mut(name).expect("a server");
        let host = self.host();
        if slot.opened.is_none() {
            let clock: Arc<dyn Clock> = Arc::new(self.clock.clone());
            let (opened, _) = open(
                &slot.entry,
                &self.connector,
                &clock,
                &host,
                Review::FirstUse,
                cancelled,
            )?;
            slot.opened = Some(opened);
        }
        let opened = slot.opened.as_mut().expect("just opened");
        opened.client.set_host(Some(&host));
        let outcome = run(opened, &slot.entry, cancelled);
        if outcome
            .as_ref()
            .is_err_and(|error| error.kind == ErrorKind::Unreachable)
        {
            opened.client.close(Some(&host));
            slot.opened = None;
        }
        outcome
    }

    /// Call `tool` of server `name` with `arguments`, within the entry's call timeout.
    pub fn call(&self, name: &str, tool: &str, arguments: Value) -> Result<Normalized, McpError> {
        self.on(name, |opened, entry, cancelled| {
            let deadline = self.clock.now_ms() + entry.call_timeout_ms();
            let answer = opened
                .client
                .call_tool(tool, arguments, deadline, cancelled)?;
            Ok(tool_result(name, tool, &answer))
        })
    }

    /// Call `tool` of server `name` with no arguments.
    pub fn tool(&self, name: &str, tool: &str) -> Result<Normalized, McpError> {
        self.call(name, tool, json!({}))
    }

    /// Call `tool` of server `name`, which must succeed.
    #[track_caller]
    pub fn runs(&self, name: &str, tool: &str) -> Normalized {
        let answer = self
            .tool(name, tool)
            .unwrap_or_else(|error| panic!("{name} {tool}: {error:?}"));
        assert!(!answer.failed, "{name} {tool}: {answer:?}");
        answer
    }

    /// Call `tool` of server `name`, which must fail with `kind`.
    #[track_caller]
    pub fn fails(&self, name: &str, tool: &str, kind: ErrorKind) -> McpError {
        let error = self.tool(name, tool).expect_err("the call fails");
        assert_eq!(error.kind, kind, "{name} {tool}: {error:?}");
        error
    }

    /// Open server `name` again, asked for by a person.
    pub fn reconnect(&self, name: &str) -> Result<Receipt, McpError> {
        let mut slots = lock(&self.slots);
        let slot = slots.get_mut(name).expect("a server");
        let clock: Arc<dyn Clock> = Arc::new(self.clock.clone());
        let (opened, receipt) = open(
            &slot.entry,
            &self.connector,
            &clock,
            &self.host(),
            Review::Reconnect,
            &|| false,
        )?;
        slot.opened = Some(opened);
        Ok(receipt)
    }

    /// Close server `name`; the next call opens it.
    pub fn disconnect(&self, name: &str) {
        let mut slots = lock(&self.slots);
        if let Some(mut opened) = slots.get_mut(name).expect("a server").opened.take() {
            opened.client.close(Some(&self.host()));
        }
    }
}

/// Whether `actual` holds `expected` as the fixtures match: an object's listed keys, an array's every item in order.
pub fn holds(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(actual), Value::Object(expected)) => expected
            .iter()
            .all(|(key, value)| actual.get(key).is_some_and(|actual| holds(actual, value))),
        (Value::Array(actual), Value::Array(expected)) => {
            actual.len() == expected.len()
                && actual
                    .iter()
                    .zip(expected)
                    .all(|(actual, expected)| holds(actual, expected))
        }
        _ => actual == expected,
    }
}

/// Assert `actual` holds `expected`.
#[track_caller]
pub fn assert_holds(actual: &Value, expected: Value) {
    assert!(
        holds(actual, &expected),
        "expected {expected}\n     got {actual}"
    );
}
