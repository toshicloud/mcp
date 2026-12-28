//! MCP OAuth 2.1 (`2026-07-28`) protocol primitives the client uses.
//!
//! Implements the Streamable HTTP (`shttp`) only restriction, `401` / `403` `WWW-Authenticate` parsing, strict
//! URLs ([`parse_url`]) with the SSRF and HTTPS guard ([`guard`]), Client ID Metadata Document URLs with no
//! Dynamic Client Registration fallback ([`resolve_client_id`]) and RFC 8707 `resource` matching
//! ([`resource_matches`]). The discovery and token flow that uses them is [`crate::oauth21_flow`].

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use toshi_egress_policy::address_table::ip_literal;
use toshi_egress_policy::{AddressClass, classify};

use crate::entry::Kind;

/// Errors raised during MCP OAuth 2.1 transport enforcement, discovery and token acquisition. None of them
/// carries a client secret or a token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OAuthError {
    /// OAuth 2.1 is only permitted on Streamable HTTP (`shttp`), never on STDIO or legacy SSE.
    UnsupportedTransport(String),
    /// A URL that doesn't parse as a strict absolute `http` or `https` URL.
    InvalidUrl(String),
    /// A URL refused by the SSRF and HTTPS guard: a non-public address, or plain `http` where `https` is due.
    InsecureUrl(String),
    /// Protected resource or authorization server metadata that couldn't be fetched or read.
    Discovery(String),
    /// An authorization server that doesn't list PKCE SHA-256 in `code_challenge_methods_supported`.
    PkceS256Missing(String),
    /// A protected resource whose `resource` doesn't cover the MCP server's URL.
    ResourceMismatch(String),
    /// A `client_metadata_url` that isn't a valid Client ID Metadata Document URL.
    CimdInvalid(String),
    /// No bearer token is available: the user has to sign in at `authorization_endpoint`.
    AuthRequired {
        authorization_endpoint: String,
        resource: String,
        scopes: Vec<String>,
        client_id: Option<String>,
    },
}

impl OAuthError {
    /// A stable machine-readable name for the failure, for an error's `data.reason`.
    pub fn reason(&self) -> &'static str {
        match self {
            OAuthError::UnsupportedTransport(_) => "unsupported_transport",
            OAuthError::InvalidUrl(_) => "invalid_url",
            OAuthError::InsecureUrl(_) => "insecure_url",
            OAuthError::Discovery(_) => "discovery_failed",
            OAuthError::PkceS256Missing(_) => "pkce_s256_missing",
            OAuthError::ResourceMismatch(_) => "resource_mismatch",
            OAuthError::CimdInvalid(_) => "cimd_invalid",
            OAuthError::AuthRequired { .. } => "auth_required",
        }
    }
}

impl fmt::Display for OAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OAuthError::UnsupportedTransport(msg) => f.write_str(msg),
            OAuthError::InvalidUrl(msg) => write!(f, "invalid OAuth URL: {msg}"),
            OAuthError::InsecureUrl(msg) => write!(f, "refused OAuth URL: {msg}"),
            OAuthError::Discovery(msg) => write!(f, "OAuth discovery failed: {msg}"),
            OAuthError::PkceS256Missing(msg) => write!(
                f,
                "no PKCE {} support: {msg}",
                crate::oauth21_flow::PKCE_METHOD
            ),
            OAuthError::ResourceMismatch(msg) => write!(f, "protected resource mismatch: {msg}"),
            OAuthError::CimdInvalid(msg) => write!(f, "invalid client metadata URL: {msg}"),
            OAuthError::AuthRequired {
                authorization_endpoint,
                resource,
                scopes,
                ..
            } => write!(
                f,
                "authorization required: sign in at {authorization_endpoint} for {resource} (scopes: {})",
                scopes.join(" ")
            ),
        }
    }
}

impl std::error::Error for OAuthError {}

/// Optional OAuth 2.1 client configuration attached to an `shttp` MCP server entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OAuthConfig {
    /// Expected authorization server issuer, including any tenant path. Defaults to the MCP origin.
    pub issuer: Option<String>,
    /// Pre-registered OAuth client identifier, if provisioned out of band.
    #[serde(alias = "clientId")]
    pub client_id: Option<String>,
    /// Pre-registered OAuth client secret (confidential clients only).
    #[serde(alias = "clientSecret")]
    pub client_secret: Option<String>,
    /// HTTPS URL hosting a Client ID Metadata Document (CIMD).
    #[serde(alias = "clientMetadataUrl")]
    pub client_metadata_url: Option<String>,
    /// Redirect URI used during authorization code exchange.
    #[serde(alias = "redirectUri")]
    pub redirect_uri: Option<String>,
    /// Initial requested scopes.
    pub scopes: Vec<String>,
}

/// Enforces that OAuth 2.1 is used strictly on Streamable HTTP (`shttp`).
pub fn ensure_shttp_transport(kind: Kind) -> Result<(), OAuthError> {
    match kind {
        Kind::Shttp => Ok(()),
        Kind::Stdio => Err(OAuthError::UnsupportedTransport(
            "OAuth 2.1 is strictly forbidden on stdio MCP transports; use Streamable HTTP (shttp)"
                .to_owned(),
        )),
        Kind::Sse => Err(OAuthError::UnsupportedTransport(
            "OAuth 2.1 requires Streamable HTTP (shttp), not legacy SSE".to_owned(),
        )),
    }
}

/// A strictly parsed absolute URL: the scheme `http` or `https` and the host lowercase (an IPv6 literal in its
/// brackets), the port only when it isn't the scheme's default, the path starting with `/`, and the query and
/// fragment when present, an empty one included.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalUrl {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
    pub query: Option<String>,
    pub fragment: Option<String>,
}

impl CanonicalUrl {
    /// `scheme://host[:port]`.
    pub fn origin(&self) -> String {
        match self.port {
            Some(port) => format!("{}://{}:{port}", self.scheme, self.host),
            None => format!("{}://{}", self.scheme, self.host),
        }
    }

    /// The path without a trailing `/`: empty for the root.
    pub fn trimmed_path(&self) -> &str {
        self.path.trim_end_matches('/')
    }

    /// Whether the host is an explicit loopback: `localhost`, `127.0.0.0/8` or `[::1]`.
    pub fn is_loopback(&self) -> bool {
        self.host == "localhost"
            || ip_literal(&self.host).is_some_and(|ip| IpAddr::is_loopback(&ip))
    }
}

/// Parses `raw` as a strict absolute `http` or `https` URL. Whitespace, control characters, `\` and userinfo
/// (`@` in the authority) are refused, as are an empty host and a port that isn't a number.
pub fn parse_url(raw: &str) -> Result<CanonicalUrl, OAuthError> {
    let bad = |why: &str| OAuthError::InvalidUrl(format!("{why}: {raw:?}"));
    let forbidden = |c: char| c.is_whitespace() || c.is_control() || c == '\\';
    if raw.is_empty() || raw.chars().any(forbidden) {
        return Err(bad("empty, or holds whitespace, a control or a backslash"));
    }
    let (scheme, rest) = raw
        .split_once("://")
        .ok_or_else(|| bad("not an absolute URL"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(bad("not an http or https URL"));
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.contains('@') {
        return Err(bad("userinfo is not allowed"));
    }
    let (host, port) = split_authority(authority).ok_or_else(|| bad("a malformed host or port"))?;
    let (before_fragment, fragment) = match tail.split_once('#') {
        Some((before, fragment)) => (before, Some(fragment.to_owned())),
        None => (tail, None),
    };
    let (path, query) = match before_fragment.split_once('?') {
        Some((path, query)) => (path, Some(query.to_owned())),
        None => (before_fragment, None),
    };
    let default = if scheme == "https" { 443 } else { 80 };
    Ok(CanonicalUrl {
        port: port.filter(|port| *port != default),
        scheme,
        host,
        path: format!("{}{path}", if path.is_empty() { "/" } else { "" }),
        query,
        fragment,
    })
}

/// The lowercase host and the port of `authority`, or `None` when either is malformed. A host whose last label is
/// numeric must be a standard dotted IPv4 literal, so no resolver reads `2130706433` or `0x7f.1` as an address.
fn split_authority(authority: &str) -> Option<(String, Option<u16>)> {
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (v6, after) = inner.split_once(']')?;
        v6.parse::<Ipv6Addr>().ok()?;
        let port = after.strip_prefix(':').or(after.is_empty().then_some(""))?;
        (format!("[{}]", v6.to_ascii_lowercase()), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host.to_ascii_lowercase(), port),
            None => (authority.to_ascii_lowercase(), ""),
        }
    };
    let port = if port.is_empty() {
        if authority.ends_with(':') {
            return None;
        }
        None
    } else if port.bytes().all(|b| b.is_ascii_digit()) {
        Some(port.parse::<u16>().ok()?)
    } else {
        return None;
    };
    if host.is_empty() {
        return None;
    }
    if !host.starts_with('[') {
        let bare = host.trim_end_matches('.');
        let last = bare.rsplit('.').next().unwrap_or_default();
        let numeric = last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x");
        let name = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'.';
        if !host.bytes().all(name) || (numeric && bare.parse::<Ipv4Addr>().is_err()) {
            return None;
        }
    }
    Some((host, port))
}

/// The SSRF and HTTPS guard. An IP literal that is private, link-local, multicast, a cloud metadata endpoint or an
/// unspecified address is always refused. `https` passes; plain `http` passes only for an explicit loopback host
/// and only when `allow_loopback_http` is set, which the caller sets only when the MCP server itself is loopback
/// `http`: an `https` server never downgrades its metadata or endpoints to `http`.
pub fn guard(url: &CanonicalUrl, allow_loopback_http: bool) -> Result<(), OAuthError> {
    if let Some(ip) = ip_literal(&url.host) {
        let class = classify(ip);
        let refused = matches!(
            class,
            AddressClass::Private
                | AddressClass::LinkLocal
                | AddressClass::Multicast
                | AddressClass::Metadata
        ) || (class == AddressClass::Loopback && !ip.is_loopback());
        if refused {
            return Err(OAuthError::InsecureUrl(format!(
                "{} is a {} address",
                url.origin(),
                class.name()
            )));
        }
    }
    match url.scheme.as_str() {
        "https" => Ok(()),
        "http" if allow_loopback_http && url.is_loopback() => Ok(()),
        _ => Err(OAuthError::InsecureUrl(format!(
            "{} is not https",
            url.origin()
        ))),
    }
}

/// Parses `raw` and passes it through [`guard`].
pub fn guarded(raw: &str, allow_loopback_http: bool) -> Result<CanonicalUrl, OAuthError> {
    let url = parse_url(raw)?;
    guard(&url, allow_loopback_http)?;
    Ok(url)
}

/// Whether plain `http` discovery is allowed for the MCP server at `server`: only when it is loopback `http`.
pub fn allows_loopback_http(server: &CanonicalUrl) -> bool {
    server.scheme == "http" && server.is_loopback()
}

/// Validates a Client ID Metadata Document URL: `https`, a path past `/`, no query, no fragment, no userinfo,
/// and a public address.
pub fn validate_cimd_url(url: &str) -> Result<(), OAuthError> {
    let parsed = parse_url(url).map_err(|e| OAuthError::CimdInvalid(e.to_string()))?;
    let why = if parsed.scheme != "https" {
        Some("it must be https")
    } else if !parsed.path.starts_with('/') || parsed.path.len() <= 1 {
        Some("it must have a path")
    } else if parsed.query.is_some() {
        Some("it must not have a query")
    } else if parsed.fragment.is_some() {
        Some("it must not have a fragment")
    } else {
        None
    };
    if let Some(why) = why {
        return Err(OAuthError::CimdInvalid(format!("{why}: {url:?}")));
    }
    guard(&parsed, false).map_err(|e| OAuthError::CimdInvalid(e.to_string()))
}

/// The `client_id` an authorization request names: the pre-registered `client_id`, else the validated
/// `client_metadata_url` (a CIMD URL is its own client id). There is no Dynamic Client Registration fallback.
pub fn resolve_client_id(config: &OAuthConfig) -> Result<Option<String>, OAuthError> {
    if let Some(url) = &config.client_metadata_url {
        validate_cimd_url(url)?;
    }
    Ok(config
        .client_id
        .clone()
        .or_else(|| config.client_metadata_url.clone()))
}

/// RFC 8707: whether the protected resource `prm_resource` covers `server_url`. Both are canonicalized and read
/// without query or fragment; the origins must be equal, and the resource's path must equal the server's or be a
/// prefix of it that ends at a `/` boundary.
pub fn resource_matches(prm_resource: &str, server_url: &str) -> bool {
    let (Ok(resource), Ok(server)) = (parse_url(prm_resource), parse_url(server_url)) else {
        return false;
    };
    if resource.origin() != server.origin() {
        return false;
    }
    let (prefix, path) = (resource.path.as_str(), server.path.as_str());
    path == prefix
        || prefix == "/"
        || (path.starts_with(prefix)
            && (prefix.ends_with('/') || path[prefix.len()..].starts_with('/')))
}

// ---------------------------------------------------------------------------
// 401 / 403 WWW-Authenticate parsing
// ---------------------------------------------------------------------------

/// Parsed `WWW-Authenticate` Bearer challenge from a `401` or `403` response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WwwAuthenticateChallenge {
    pub scheme: String,
    pub resource_metadata: Option<String>,
    pub scopes: Vec<String>,
    pub error: Option<String>,
}

/// Parses a `WWW-Authenticate` header (e.g. `Bearer resource_metadata="...", scope="a b"`).
pub fn parse_www_authenticate(header: &str) -> Option<WwwAuthenticateChallenge> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (scheme, rest) = match trimmed.split_once(char::is_whitespace) {
        Some((s, r)) => (s.trim(), r.trim()),
        None => (trimmed, ""),
    };
    if scheme.is_empty() {
        return None;
    }
    let mut challenge = WwwAuthenticateChallenge {
        scheme: scheme.to_owned(),
        ..Default::default()
    };
    for (key, value) in parse_auth_params(rest) {
        match key.to_ascii_lowercase().as_str() {
            "resource_metadata" => challenge.resource_metadata = Some(value),
            "scope" => {
                challenge.scopes = value
                    .split_whitespace()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
            "error" => challenge.error = Some(value),
            _ => {}
        }
    }
    Some(challenge)
}

fn parse_auth_params(input: &str) -> Vec<(String, String)> {
    let mut params = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        let key = input[key_start..i].trim();
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut val = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    val.push(bytes[i] as char);
                    i += 1;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    val.push(bytes[i] as char);
                    i += 1;
                }
            }
            val
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            input[val_start..i].trim().to_owned()
        };
        if !key.is_empty() {
            params.push((key.to_owned(), value));
        }
    }
    params
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_restriction_allows_shttp_and_refuses_stdio() {
        assert!(ensure_shttp_transport(Kind::Shttp).is_ok());
        assert!(matches!(
            ensure_shttp_transport(Kind::Stdio),
            Err(OAuthError::UnsupportedTransport(_))
        ));
        assert!(matches!(
            ensure_shttp_transport(Kind::Sse),
            Err(OAuthError::UnsupportedTransport(_))
        ));
    }

    #[test]
    fn parses_www_authenticate_and_discovery_urls() {
        let ch = parse_www_authenticate(
            r#"Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/api", scope="files:read files:write", error="insufficient_scope""#,
        )
        .expect("challenge");
        assert_eq!(ch.scheme, "Bearer");
        assert_eq!(
            ch.resource_metadata.as_deref(),
            Some("https://mcp.example.com/.well-known/oauth-protected-resource/api")
        );
        assert_eq!(ch.scopes, vec!["files:read", "files:write"]);
        assert_eq!(ch.error.as_deref(), Some("insufficient_scope"));
    }

    #[test]
    fn urls_parse_strictly_and_canonically() {
        let url = parse_url("HTTPS://MCP.Example.COM:443/api?x=1#f").expect("parses");
        assert_eq!(url.origin(), "https://mcp.example.com");
        assert_eq!(
            (
                url.path.as_str(),
                url.query.as_deref(),
                url.fragment.as_deref()
            ),
            ("/api", Some("x=1"), Some("f"))
        );
        assert_eq!(
            parse_url("http://localhost:80").expect("parses").origin(),
            "http://localhost"
        );
        assert_eq!(
            parse_url("http://localhost:8080").expect("parses").path,
            "/"
        );
        assert_eq!(
            parse_url("https://[::1]:8443/x").expect("parses").origin(),
            "https://[::1]:8443"
        );
        for bad in [
            concat!("https://good.example", "@", "evil.example/"),
            "https://evil.example\\@good.example/",
            "https://ex ample.com/",
            "https://example.com/\r\nX: y",
            "https:///path",
            "https://:443/",
            "https://example.com:/",
            "https://example.com:99999/",
            "https://example.com:12a/",
            "ftp://example.com/",
            "example.com/path",
            "https://2130706433/",
            "https://0x7f.1/",
            "https://ex%41mple.com/",
            "https://[::1/",
        ] {
            assert!(
                matches!(parse_url(bad), Err(OAuthError::InvalidUrl(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_guard_refuses_private_and_metadata_addresses_and_plain_http() {
        for refused in [
            "https://169.254.169.254/latest",
            "https://10.0.0.1/",
            "https://192.168.1.4/",
            "https://[fe80::1]/",
            "https://224.0.0.1/",
            "https://0.0.0.0/",
            "http://127.0.0.1/",
            "http://mcp.example.com/",
        ] {
            assert!(
                matches!(guarded(refused, false), Err(OAuthError::InsecureUrl(_))),
                "{refused}"
            );
        }
        // Loopback http passes only when the caller allows it, and never for a non-loopback host.
        assert!(guarded("http://127.0.0.1:8080/", true).is_ok());
        assert!(guarded("http://[::1]/", true).is_ok());
        assert!(guarded("http://localhost/", true).is_ok());
        assert!(guarded("http://mcp.example.com/", true).is_err());
        assert!(guarded("http://10.0.0.1/", true).is_err());
        assert!(guarded("https://mcp.example.com/", false).is_ok());
        assert!(guarded("https://8.8.8.8/", false).is_ok());
        assert!(allows_loopback_http(
            &parse_url("http://127.0.0.1:9/mcp").expect("parses")
        ));
        assert!(!allows_loopback_http(
            &parse_url("https://127.0.0.1:9/mcp").expect("parses")
        ));
        assert!(!allows_loopback_http(
            &parse_url("http://mcp.example.com/mcp").expect("parses")
        ));
    }

    #[test]
    fn cimd_urls_are_https_with_a_path_and_nothing_else() {
        assert!(validate_cimd_url("https://client.example.com/oauth/metadata.json").is_ok());
        for bad in [
            "http://client.example.com/metadata.json",
            "https://client.example.com/",
            "https://client.example.com",
            "https://client.example.com/m.json?v=1",
            "https://client.example.com/m.json#x",
            concat!("https://user", "@", "client.example.com/m.json"),
            "https://169.254.169.254/m.json",
            "https://10.0.0.1/m.json",
        ] {
            assert!(
                matches!(validate_cimd_url(bad), Err(OAuthError::CimdInvalid(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_client_id_is_the_registered_one_or_the_cimd_url_and_never_registered_dynamically() {
        let cimd = "https://client.example.com/oauth/metadata.json";
        let config = |client_id: Option<&str>, url: Option<&str>| OAuthConfig {
            client_id: client_id.map(str::to_owned),
            client_metadata_url: url.map(str::to_owned),
            ..OAuthConfig::default()
        };
        assert_eq!(
            resolve_client_id(&config(None, Some(cimd))),
            Ok(Some(cimd.to_owned()))
        );
        assert_eq!(
            resolve_client_id(&config(Some("cid"), Some(cimd))),
            Ok(Some("cid".to_owned()))
        );
        assert_eq!(
            resolve_client_id(&config(Some("cid"), None)),
            Ok(Some("cid".to_owned()))
        );
        assert_eq!(resolve_client_id(&config(None, None)), Ok(None));
        assert!(matches!(
            resolve_client_id(&config(
                Some("cid"),
                Some("http://client.example.com/m.json")
            )),
            Err(OAuthError::CimdInvalid(_))
        ));
    }

    #[test]
    fn a_resource_covers_its_own_path_and_the_paths_under_it_on_the_same_origin() {
        let server = "https://mcp.example.com/api/mcp";
        for covers in [
            "https://mcp.example.com/api/mcp",
            "https://MCP.example.com:443/api/mcp",
            "https://mcp.example.com/api",
            "https://mcp.example.com/api/",
            "https://mcp.example.com/",
            "https://mcp.example.com",
        ] {
            assert!(resource_matches(covers, server), "{covers}");
        }
        for misses in [
            "https://mcp.example.com/ap",
            "https://mcp.example.com/api/mcp/deeper",
            "https://mcp.example.com/other",
            "https://evil.example.com/api/mcp",
            "http://mcp.example.com/api/mcp",
            "https://mcp.example.com:8443/api/mcp",
            "not a url",
        ] {
            assert!(!resource_matches(misses, server), "{misses}");
        }
    }

    #[test]
    fn an_auth_required_error_names_the_endpoint_resource_and_scopes() {
        let error = OAuthError::AuthRequired {
            authorization_endpoint: "https://as.example.com/authorize".to_owned(),
            resource: "https://mcp.example.com/mcp".to_owned(),
            scopes: vec!["files:read".to_owned()],
            client_id: Some("cid".to_owned()),
        };
        let text = error.to_string();
        assert!(text.contains("https://as.example.com/authorize"), "{text}");
        assert!(text.contains("https://mcp.example.com/mcp"), "{text}");
        assert!(text.contains("files:read"), "{text}");
        assert_eq!(error.reason(), "auth_required");
    }
}
