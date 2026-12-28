//! One MCP server's entry: its fields as a config writes them, checked before it is used.
//!
//! **Checks.** An entry is refused, with an error naming it, when its name breaks the server-name rule, it doesn't
//! decode, its `transport` or `scope` is none of theirs, or it names no source: `command` for stdio, `url` for
//! sse and shttp. An sse or shttp `url` is an http:// or https:// one whose authority, after any userinfo, is a host
//! and an optional port, with no `@` and host after it ([`names_a_host`]).
//!
//! **Redaction.** [`Entry::redacted`] is the entry as a listing shows it: every `env` and `headers` value
//! replaced by [`REDACTED`], their names kept, and its `url` without the secrets a url can hold ([`hidden_url`]).

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::error::{ErrorKind, McpError};
use crate::names::{quoted, server_problem};

/// What `call_timeout_ms` and `connect_timeout_ms` are when unset.
pub const DEFAULT_TIMEOUT_MS: u64 = 60_000;
/// What a redacted value reads.
pub const REDACTED: &str = "[redacted]";

/// How a server is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A program, over newline-delimited JSON-RPC on its stdin and stdout.
    Stdio,
    /// The HTTP+SSE transport.
    Sse,
    /// Streamable HTTP.
    Shttp,
}

impl Kind {
    /// The transport's config name.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Stdio => "stdio",
            Kind::Sse => "sse",
            Kind::Shttp => "shttp",
        }
    }
}

/// An entry's fields as a config writes them; the camelCase names are read too.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// `stdio`, `sse` or `shttp`; empty: from the source it names.
    pub transport: String,
    /// A stdio server's program.
    pub command: String,
    /// Its arguments.
    pub args: Vec<String>,
    /// Its environment: secret.
    pub env: BTreeMap<String, String>,
    /// An sse or shttp server's endpoint.
    pub url: String,
    /// The headers sent to it: secret.
    pub headers: BTreeMap<String, String>,
    /// `false`: the server's tools are deferred, not reached through Code Mode.
    pub codemode: Option<bool>,
    /// `true`: with Code Mode off, the server's tools are exposed directly, not deferred.
    #[serde(alias = "alwaysLoad")]
    pub always_load: Option<bool>,
    /// `shared` (empty) or `session`.
    pub scope: String,
    /// Tool names, as the server gives them, never registered.
    #[serde(alias = "disabledTools")]
    pub disabled_tools: Vec<String>,
    /// How long one tool call may run; 0: the default.
    #[serde(alias = "callTimeoutMs")]
    pub call_timeout_ms: u64,
    /// How long the connect and handshake may take; 0: the default.
    #[serde(alias = "connectTimeoutMs")]
    pub connect_timeout_ms: u64,
    /// Optional OAuth 2.1 configuration (Streamable HTTP only).
    #[serde(default)]
    pub oauth: Option<crate::oauth21::OAuthConfig>,
}

/// Where an entry comes from. It is part of the entry's identity, so the same server from two places is approved twice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    /// The user's or project's own config.
    Config,
    /// The named plugin.
    Plugin(String),
    /// Added while the process runs.
    Added,
}

/// A checked entry: one that can be started.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// The server's name.
    pub name: String,
    /// How it is reached.
    pub kind: Kind,
    /// Its fields.
    pub config: ServerConfig,
    /// Where it comes from.
    pub origin: Origin,
    /// The file it was read from; empty for none.
    pub source_path: String,
    /// Whether this server entry originated from a project/workspace config layer (`project` / `project-local`).
    pub project_scoped: bool,
    /// The project's identity, as the host knows it. Empty on a project-scoped entry refuses its first pin.
    pub project_scope: String,
    /// The host's own policy: nobody can answer a prompt. Never read from a server's definition.
    pub unattended: bool,
}

fn invalid(message: String) -> McpError {
    McpError::new(ErrorKind::InvalidArgument, message)
}

impl Entry {
    /// The entry `value` defines for server `name`, or why it is refused.
    pub fn new(
        name: &str,
        value: &Value,
        origin: Origin,
        source_path: &str,
    ) -> Result<Entry, McpError> {
        let server = format!("server {}", quoted(name));
        if let Some(problem) = server_problem(name) {
            return Err(invalid(format!("{server}: {problem}")));
        }
        let config: ServerConfig = serde_json::from_value(value.clone())
            .map_err(|e| invalid(format!("{server}: the entry doesn't decode: {e}")))?;
        let kind = match config.transport.as_str() {
            "stdio" => Kind::Stdio,
            "sse" => Kind::Sse,
            "shttp" => Kind::Shttp,
            "" if !config.command.is_empty() => Kind::Stdio,
            "" if !config.url.is_empty() => Kind::Shttp,
            "" => {
                return Err(invalid(format!(
                    "{server} names no source: a stdio server names its command, an sse or shttp one its url"
                )));
            }
            other => {
                return Err(invalid(format!(
                    "{server}: transport is stdio, sse or shttp, not {}",
                    quoted(other)
                )));
            }
        };
        match kind {
            Kind::Stdio if config.command.trim().is_empty() => {
                return Err(invalid(format!(
                    "{server} names no source: a stdio server names its command"
                )));
            }
            Kind::Sse | Kind::Shttp if config.url.trim().is_empty() => {
                return Err(invalid(format!(
                    "{server} names no source: an {} server names its url",
                    kind.name()
                )));
            }
            Kind::Sse | Kind::Shttp
                if !(config.url.starts_with("https://") || config.url.starts_with("http://")) =>
            {
                return Err(invalid(format!(
                    "{server}: its url is an http:// or https:// one"
                )));
            }
            Kind::Sse | Kind::Shttp if !names_a_host(&config.url) => {
                return Err(invalid(format!(
                    "{server}: its url names a host and an optional port after any userinfo, so a /, ? or # in a userinfo is percent-encoded"
                )));
            }
            _ => {}
        }
        if !matches!(config.scope.as_str(), "" | "shared" | "session") {
            return Err(invalid(format!(
                "{server}: scope is shared or session, not {}",
                quoted(&config.scope)
            )));
        }
        if config.oauth.is_some() {
            crate::oauth21::ensure_shttp_transport(kind)
                .map_err(|e| invalid(format!("{server}: {e}")))?;
        }
        Ok(Entry {
            name: name.to_string(),
            kind,
            config,
            origin,
            source_path: source_path.to_string(),
            project_scoped: false,
            project_scope: String::new(),
            unattended: false,
        })
    }

    /// How long one tool call may run, in milliseconds.
    pub fn call_timeout_ms(&self) -> u64 {
        if self.config.call_timeout_ms == 0 {
            DEFAULT_TIMEOUT_MS
        } else {
            self.config.call_timeout_ms
        }
    }

    /// How long the connect and its handshake may take, in milliseconds.
    pub fn connect_timeout_ms(&self) -> u64 {
        if self.config.connect_timeout_ms == 0 {
            DEFAULT_TIMEOUT_MS
        } else {
            self.config.connect_timeout_ms
        }
    }

    /// Whether the server gets one instance per session.
    pub fn per_session(&self) -> bool {
        self.config.scope == "session"
    }

    /// Whether its tools are reached through Code Mode.
    pub fn codemode(&self) -> bool {
        self.config.codemode != Some(false)
    }

    /// Whether its tools are exposed directly when Code Mode is off, not deferred behind `tool_search`.
    pub fn always_load(&self) -> bool {
        self.config.always_load.unwrap_or(false)
    }

    /// Active secret values configured on this entry (headers, env, OAuth client secret) for
    /// feeding [`crate::redactor::SecretRedactor`].
    pub fn active_secrets(&self) -> Vec<String> {
        let mut secrets: Vec<String> = self
            .config
            .headers
            .values()
            .chain(self.config.env.values())
            .cloned()
            .collect();
        if let Some(oauth) = &self.config.oauth
            && let Some(secret) = &oauth.client_secret
        {
            secrets.push(secret.clone());
        }
        secrets
    }

    /// The resolved config an instance is shared by: the name and every field that reaches the server, `env` and
    /// `headers` included, so different credentials never share one. It holds secrets: it is a key, never shown.
    /// It is also the key of the entry's tool and catalog pins, so it holds no presentation-only flag: `codemode`
    /// and `always_load` change how tools are offered, never which server they come from, and toggling one must
    /// not hand the entry fresh pins and so lift its quarantine.
    pub fn fingerprint(&self) -> String {
        // Changing policy must not reuse live clients, lists or cached results from
        // a headless bootstrap. The durable receipt stays at the same recipe key.
        let recipe = self.recipe();
        if self.unattended {
            format!("unattended:{recipe}")
        } else {
            recipe
        }
    }

    /// What the entry is, whatever the host's policy: the text its durable approval is keyed by
    /// ([`crate::first_pin::receipt_key`]). It holds secrets, as [`Entry::fingerprint`] does.
    pub fn recipe(&self) -> String {
        let c = &self.config;
        json!([
            self.name,
            self.kind.name(),
            c.command,
            c.args,
            c.env,
            c.url,
            c.headers,
            c.oauth,
            self.per_session(),
            self.project_scoped,
            self.project_scope,
            self.source_path,
            match &self.origin {
                Origin::Config => json!(["config"]),
                Origin::Added => json!(["added"]),
                Origin::Plugin(id) => json!(["plugin", id]),
            }
        ])
        .to_string()
    }

    /// The entry as a listing shows it, as JSON: `env` and `headers` values redacted, and its `url` as
    /// [`hidden_url`] shows it.
    pub fn redacted(&self) -> Value {
        let c = &self.config;
        let hidden = |map: &BTreeMap<String, String>| -> Value {
            Value::Object(
                map.keys()
                    .map(|name| (name.clone(), json!(REDACTED)))
                    .collect(),
            )
        };
        let mut server = Map::new();
        server.insert("name".into(), json!(self.name));
        server.insert("transport".into(), json!(self.kind.name()));
        if !c.command.is_empty() {
            server.insert("command".into(), json!(c.command));
        }
        if !c.args.is_empty() {
            server.insert("args".into(), json!(c.args));
        }
        if !c.env.is_empty() {
            server.insert("env".into(), hidden(&c.env));
        }
        if !c.url.is_empty() {
            server.insert("url".into(), json!(hidden_url(&c.url)));
        }
        if !c.headers.is_empty() {
            server.insert("headers".into(), hidden(&c.headers));
        }
        if let Some(codemode) = c.codemode {
            server.insert("codemode".into(), json!(codemode));
        }
        if let Some(always_load) = c.always_load {
            server.insert("alwaysLoad".into(), json!(always_load));
        }
        if !c.scope.is_empty() {
            server.insert("scope".into(), json!(c.scope));
        }
        if !c.disabled_tools.is_empty() {
            server.insert("disabledTools".into(), json!(c.disabled_tools));
        }
        if c.call_timeout_ms != 0 {
            server.insert("callTimeoutMs".into(), json!(c.call_timeout_ms));
        }
        if c.connect_timeout_ms != 0 {
            server.insert("connectTimeoutMs".into(), json!(c.connect_timeout_ms));
        }
        Value::Object(server)
    }
}

/// `url` as a listing shows it: its userinfo, each query value and its fragment replaced by [`REDACTED`], its scheme,
/// host, port, path and query names kept. The authority ends at the first `/`, `?` or `#` and its userinfo at the
/// last `@` in it; a query part with no `=` is all value. A url with none of the three comes back as it is. One
/// that doesn't name a host ([`names_a_host`]) shows as its scheme and [`REDACTED`] alone: a `/`, `?` or `#` in a
/// userinfo ends the authority before its `@`, which leaves the rest of the secret in what follows.
pub fn hidden_url(url: &str) -> String {
    let (scheme, authority, rest) = split_url(url);
    if !names_a_host(url) {
        return format!("{scheme}{REDACTED}");
    }
    let host = host_of(authority);
    let (rest, fragment) = match rest.split_once('#') {
        Some((rest, _)) => (rest, Some(REDACTED)),
        None => (rest, None),
    };
    let (path, query) = match rest.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (rest, None),
    };
    let mut shown = if host.len() == authority.len() {
        format!("{scheme}{host}{path}")
    } else {
        format!("{scheme}{REDACTED}@{host}{path}")
    };
    if let Some(query) = query {
        let parts: Vec<String> = query
            .split('&')
            .map(|part| match part.split_once('=') {
                Some((name, _)) => format!("{name}={REDACTED}"),
                None if part.is_empty() => String::new(),
                None => REDACTED.to_string(),
            })
            .collect();
        shown.push('?');
        shown.push_str(&parts.join("&"));
    }
    if let Some(fragment) = fragment {
        shown.push('#');
        shown.push_str(fragment);
    }
    shown
}

/// Whether `url` names a host: its authority, after any userinfo, is a host name or IPv4 address, or an IPv6 address
/// in brackets, then `:` and the port's digits, or nothing, and what follows it holds no `@` and host
/// that reads as one.
pub fn names_a_host(url: &str) -> bool {
    let (_, authority, rest) = split_url(url);
    is_host_and_port(host_of(authority)) && !host_after_an_at(rest)
}

/// Whether `rest`, what follows a url's authority, holds an `@` and then text that reads as a host: up to the next
/// `/`, `?` or `#` or the end, it holds a `.` or `:` or starts with `[`. A `/`, `?` or `#` in a userinfo, with or
/// without a `:` before it, ends the authority before the userinfo's `@`, so the url's host is there and the
/// secret's start in the authority. An `@` and a name, as in `/users/@me`, is the path's.
fn host_after_an_at(rest: &str) -> bool {
    rest.match_indices('@').any(|(at, _)| {
        let after = &rest[at + 1..];
        let segment = &after[..after.find(['/', '?', '#']).unwrap_or(after.len())];
        segment.starts_with('[') || segment.contains(['.', ':'])
    })
}

/// `url` in three: its scheme with its `://` (empty when it has none), its authority, which ends at the first `/`,
/// `?` or `#`, and what follows.
fn split_url(url: &str) -> (&str, &str, &str) {
    let (scheme, rest) = match url.find("://") {
        Some(at) => url.split_at(at + 3),
        None => ("", url),
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(end);
    (scheme, authority, rest)
}

/// `authority`'s host and port: what follows its last `@`, which ends a userinfo.
fn host_of(authority: &str) -> &str {
    authority
        .rfind('@')
        .map_or(authority, |at| &authority[at + 1..])
}

/// Whether `host` is a host and an optional port, as [`names_a_host`] reads them.
fn is_host_and_port(host: &str) -> bool {
    let (named, port) = match host.strip_prefix('[') {
        Some(bracketed) => match bracketed.split_once(']') {
            Some((address, port)) => (
                !address.is_empty()
                    && address.chars().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '%' | '-' | '_' | '~')
                    }),
                port,
            ),
            None => return false,
        },
        None => {
            let (name, port) = host.split_at(host.find(':').unwrap_or(host.len()));
            (!name.is_empty() && name.chars().all(is_name_char), port)
        }
    };
    named
        && (port.is_empty()
            || port
                .strip_prefix(':')
                .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_digit())))
}

/// A character a host name holds: a letter or digit, one of `-._~`, a `%` of a percent-encoding, a sub-delimiter,
/// or one past ASCII, as an internationalized name has.
fn is_name_char(c: char) -> bool {
    !c.is_ascii() || c.is_ascii_alphanumeric() || "-._~%!$&'()*+,;=".contains(c)
}

#[cfg(test)]
mod oauth_config_tests {
    use super::*;

    #[test]
    fn oauth_config_rejected_on_stdio_and_accepted_on_shttp() {
        let stdio = json!({
            "transport": "stdio",
            "command": "mcp-server",
            "oauth": { "clientId": "cid-1" }
        });
        assert!(Entry::new("local", &stdio, Origin::Config, "").is_err());

        let shttp = json!({
            "transport": "shttp",
            "url": "https://mcp.example.com/v1",
            "oauth": { "clientId": "cid-1", "clientSecret": "secret-val-123" }
        });
        let entry = Entry::new("remote", &shttp, Origin::Config, "").expect("shttp oauth valid");
        assert!(
            entry
                .active_secrets()
                .contains(&"secret-val-123".to_owned())
        );
    }
}
