//! Server and tool names, and the registry name `mcp__<server>__<tool>` they make.
//!
//! A server name is 1 to [`MAX_SERVER_NAME`] bytes of ASCII letters, digits, `_` and `-`, holds no `__` and doesn't
//! end in `_`. A tool name, as the server gives it, is 1 to [`MAX_TOOL_NAME`] bytes of ASCII letters, digits, `_`,
//! `-` and `.`. Neither can hold a space, a line break, a quote, a tag or a glob character, so neither can write
//! anything into a prompt, a permission rule or a registry name but itself.
//!
//! The registry name splits at the first `__` after `mcp__`. A server name has no `__` and doesn't end in `_`,
//! so the first `__` after the prefix is always the one that ends the server name: `mcp__a__b__c` is server `a`,
//! tool `b__c`, and no two (server, tool) pairs make the same registry name.

/// What every MCP tool's registry name starts with.
pub const PREFIX: &str = "mcp__";
/// What separates the server name from the tool name.
pub const SEPARATOR: &str = "__";
/// The longest server name, in bytes.
pub const MAX_SERVER_NAME: usize = 64;
/// The longest tool name, in bytes.
pub const MAX_TOOL_NAME: usize = 128;

/// Why `name` can't name a server, or `None` when it can.
pub fn server_problem(name: &str) -> Option<String> {
    if name.is_empty() {
        return Some("a server name can't be empty".to_string());
    }
    if name.len() > MAX_SERVER_NAME {
        return Some(format!("a server name is at most {MAX_SERVER_NAME} bytes"));
    }
    if name.contains(SEPARATOR) {
        return Some("a server name can't contain __".to_string());
    }
    if name.ends_with('_') {
        return Some("a server name can't end in _".to_string());
    }
    if let Some(c) = name
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-')))
    {
        return Some(format!(
            "a server name holds only ASCII letters, digits, _ and -, not {c:?}"
        ));
    }
    None
}

/// Why `name` can't name a tool, or `None` when it can.
pub fn tool_problem(name: &str) -> Option<String> {
    if name.is_empty() {
        return Some("a tool name can't be empty".to_string());
    }
    if name.len() > MAX_TOOL_NAME {
        return Some(format!("a tool name is at most {MAX_TOOL_NAME} bytes"));
    }
    if let Some(c) = name
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
    {
        return Some(format!(
            "a tool name holds only ASCII letters, digits, _, - and ., not {c:?}"
        ));
    }
    None
}

/// `name` between single quotes for an error message: control characters, quotes and backslashes escaped, and cut
/// after 80 characters, so a refused name can't break the line it is quoted in.
pub fn quoted(name: &str) -> String {
    let mut text: String = name.chars().take(80).flat_map(char::escape_debug).collect();
    if name.chars().count() > 80 {
        text.push('…');
    }
    format!("'{text}'")
}

/// The registry name of `tool` on `server`: `mcp__<server>__<tool>`.
pub fn registry_name(server: &str, tool: &str) -> String {
    format!("{PREFIX}{server}{SEPARATOR}{tool}")
}

/// The server and tool a registry name names, split at the first `__` after `mcp__`; `None` for a name that
/// isn't an MCP tool's, or whose parts aren't a valid server and tool name.
pub fn split(name: &str) -> Option<(&str, &str)> {
    let rest = name.strip_prefix(PREFIX)?;
    let at = rest.find(SEPARATOR)?;
    let (server, tool) = (&rest[..at], &rest[at + SEPARATOR.len()..]);
    if server_problem(server).is_some() || tool_problem(tool).is_some() {
        return None;
    }
    Some((server, tool))
}

/// Whether `name` matches `pattern`, a name or a glob where `*` matches any run of characters and `?` any one.
pub fn glob(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    wildcard_matches(&pattern, &name)
}

/// Linear backtracking: only the last `*` is ever retried, so no pattern is exponential.
fn wildcard_matches(pattern: &[char], text: &[char]) -> bool {
    let (mut pi, mut ti) = (0, 0);
    let (mut star_p, mut star_t) = (None, 0);
    while ti < text.len() {
        if pi < pattern.len() && pattern[pi] == '*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if pi < pattern.len() && (pattern[pi] == text[ti] || pattern[pi] == '?') {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}
