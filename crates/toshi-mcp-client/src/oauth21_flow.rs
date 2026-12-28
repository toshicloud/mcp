//! MCP OAuth 2.1 (`2026-07-28`) discovery and token acquisition, run when a Streamable HTTP server answers `401`.
//!
//! 1. Protected Resource Metadata (RFC 9728): the challenge's `resource_metadata`, which must be on the MCP server's
//!    own origin, or `{origin}/.well-known/oauth-protected-resource{path}`, then, when that answers `404` for a
//!    server below the root, `{origin}/.well-known/oauth-protected-resource`. Its `resource` must cover the
//!    server's URL (RFC 8707), and it must name an authorization server.
//! 2. Authorization Server Metadata (RFC 8414 `oauth-authorization-server`, then OpenID Connect discovery): its
//!    endpoints pass the SSRF and HTTPS guard, it must name its `issuer`, exactly the one asked for (only the
//!    scheme's and host's case and a default port may differ), and it must list PKCE SHA-256.
//! 3. The bearer token, from the host's [`TokenProvider`]: it gets what discovery found and the CIMD `client_id`, never
//!    a client secret. A missing provider or an answer without a bearer token is [`OAuthError::AuthRequired`], naming
//!    where to sign in.
//!
//! Every metadata fetch is a `GET` with no `Authorization` header; a redirect, a status other than `200`, or a body
//! past [`MAX_METADATA_BYTES`] is refused. Every fetch and token request is stopped by the request's [`CancelToken`],
//! and none is made once it is stopped.

use serde::Deserialize;

use crate::backend::{HttpBackend, HttpRequest};
use crate::cancel::CancelToken;
use crate::error::McpError;
use crate::oauth21::{
    CanonicalUrl, OAuthConfig, OAuthError, WwwAuthenticateChallenge, allows_loopback_http, guarded,
    parse_url, resolve_client_id, resource_matches,
};

/// The most a metadata document may hold, in bytes.
pub const MAX_METADATA_BYTES: usize = 64 * 1024;
/// The PKCE method an authorization server must support.
pub const PKCE_METHOD: &str = concat!("S", "256");

/// A bearer token and the one origin it may be sent to.
#[derive(Clone, PartialEq, Eq)]
pub struct BoundToken {
    /// `scheme://host[:port]` of the MCP server the token was acquired for.
    pub origin: String,
    /// The bearer token itself.
    pub token: String,
}

impl std::fmt::Debug for BoundToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundToken")
            .field("origin", &self.origin)
            .field("token", &"[redacted]")
            .finish()
    }
}

/// What discovery found for one MCP server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Discovered {
    /// The MCP server's origin, the one a token is bound to.
    pub origin: String,
    /// The MCP server's URL.
    pub server_url: String,
    /// The protected resource's `resource`, the RFC 8707 `resource` parameter.
    pub resource: String,
    /// The authorization server's issuer.
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    /// The scopes to ask for: the challenge's, else the config's, else the resource's `scopes_supported`.
    pub scopes: Vec<String>,
    /// The client id: the registered one, else the Client ID Metadata Document URL.
    pub client_id: Option<String>,
}

/// The `Authorization` a [`TokenProvider`] would put on a request to the MCP server.
#[derive(Clone, PartialEq, Eq)]
pub struct AppliedAuthorization {
    /// The URL it is for; empty for [`Discovered::server_url`]. One on another origin is refused.
    pub url: String,
    /// The header's whole value, `Bearer <token>`.
    pub authorization: String,
}

impl std::fmt::Debug for AppliedAuthorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppliedAuthorization")
            .field("url", &self.url)
            .field("authorization", &"[redacted]")
            .finish()
    }
}

/// Supplies the bearer token for a server discovery has checked. How it gets one is its own: a stored token, a refresh,
/// or a sign-in with a browser and a loopback redirect.
///
/// An authorization code request must use PKCE with [`PKCE_METHOD`] and send [`Discovered::resource`] as the RFC 8707
/// `resource`; a stored token must have been issued by [`Discovered::issuer`] for that resource.
pub trait TokenProvider: Send + Sync {
    /// The authorization for `discovered`, stopped with `cancel`. An error is
    /// [`OAuthError::AuthRequired`] to the caller, which names where to sign in and not the error.
    fn authorization(
        &self,
        discovered: &Discovered,
        cancel: &CancelToken,
    ) -> Result<AppliedAuthorization, McpError>;
}

#[derive(Deserialize)]
struct ResourceMetadata {
    #[serde(default)]
    resource: String,
    #[serde(default)]
    authorization_servers: Vec<String>,
    #[serde(default)]
    scopes_supported: Vec<String>,
}

#[derive(Deserialize)]
struct ServerMetadata {
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    authorization_endpoint: String,
    #[serde(default)]
    token_endpoint: String,
    #[serde(default)]
    code_challenge_methods_supported: Vec<String>,
}

/// Discovery, then the token: what the transport runs on a `401`, stopped with `stop`.
pub fn discover_and_acquire(
    http: &dyn HttpBackend,
    tokens: Option<&dyn TokenProvider>,
    server_url: &str,
    challenge: Option<&WwwAuthenticateChallenge>,
    oauth: Option<&OAuthConfig>,
    stop: &CancelToken,
) -> Result<BoundToken, OAuthError> {
    let discovered = discover(http, server_url, challenge, oauth, stop)?;
    acquire(tokens, &discovered, stop)
}

/// Protected Resource Metadata, then Authorization Server Metadata, for the MCP server at `server_url`.
pub fn discover(
    http: &dyn HttpBackend,
    server_url: &str,
    challenge: Option<&WwwAuthenticateChallenge>,
    oauth: Option<&OAuthConfig>,
    stop: &CancelToken,
) -> Result<Discovered, OAuthError> {
    let server = parse_url(server_url)?;
    let loopback = allows_loopback_http(&server);
    guarded(server_url, loopback)?;
    let (prm_url, answered) = match challenge.and_then(|c| c.resource_metadata.as_deref()) {
        Some(raw) => {
            let url = guarded(raw, loopback)?;
            if url.origin() != server.origin() {
                return Err(OAuthError::InsecureUrl(format!(
                    "resource_metadata {} is not on the MCP server's origin {}",
                    url.origin(),
                    server.origin()
                )));
            }
            (raw.to_owned(), fetch(http, raw, stop)?)
        }
        None => {
            // RFC 9728: the path-specific document first, then the origin's own for a server below the root.
            let root = format!("{}/.well-known/oauth-protected-resource", server.origin());
            let specific = format!("{root}{}", server.trimmed_path());
            match fetch(http, &specific, stop)? {
                (404, _) if specific != root => {
                    let answered = fetch(http, &root, stop)?;
                    (root, answered)
                }
                answered => (specific, answered),
            }
        }
    };
    let prm: ResourceMetadata = match answered {
        (200, body) => read(&prm_url, &body)?,
        (status, _) => {
            return Err(OAuthError::Discovery(format!(
                "{prm_url} answered HTTP {status}"
            )));
        }
    };
    if !resource_matches(&prm.resource, server_url) {
        return Err(OAuthError::ResourceMismatch(format!(
            "resource {:?} doesn't cover {server_url}",
            prm.resource
        )));
    }
    let issuer_raw = prm.authorization_servers.first().ok_or_else(|| {
        OAuthError::Discovery(format!("{prm_url} names no authorization_servers"))
    })?;
    let issuer = guarded(issuer_raw, loopback)?;
    if issuer.query.is_some() || issuer.fragment.is_some() {
        return Err(OAuthError::InvalidUrl(format!(
            "issuer {issuer_raw:?} has a query or fragment"
        )));
    }
    // PRM and AS metadata agreeing with each other is not a trust anchor. Check before
    // contacting the advertised AS, including on the challenge-only (no oauth block) path.
    let origin = server.origin();
    let expected = oauth
        .and_then(|config| config.issuer.as_deref())
        .unwrap_or(&origin);
    if !same_issuer(issuer_raw, expected) {
        return Err(OAuthError::Discovery(
            "unexpected authorization server issuer; configure oauth.issuer for this MCP server"
                .into(),
        ));
    }
    let asm = server_metadata(http, &issuer, stop)?;
    let named = asm.issuer.as_deref().unwrap_or_default();
    if named.is_empty() {
        return Err(OAuthError::Discovery(format!(
            "{issuer_raw}'s metadata names no issuer"
        )));
    }
    if !same_issuer(named, issuer_raw) {
        return Err(OAuthError::Discovery(format!(
            "issuer {named:?} is not the expected {issuer_raw:?}"
        )));
    }
    guarded(&asm.authorization_endpoint, loopback)?;
    guarded(&asm.token_endpoint, loopback)?;
    if !asm
        .code_challenge_methods_supported
        .iter()
        .any(|m| m == PKCE_METHOD)
    {
        return Err(OAuthError::PkceS256Missing(format!(
            "{issuer_raw} lists code_challenge_methods_supported {:?}",
            asm.code_challenge_methods_supported
        )));
    }
    let scopes = [
        challenge.map(|c| c.scopes.clone()).unwrap_or_default(),
        oauth.map(|o| o.scopes.clone()).unwrap_or_default(),
        prm.scopes_supported,
    ]
    .into_iter()
    .find(|scopes| !scopes.is_empty())
    .unwrap_or_default();
    let client_id = match oauth {
        Some(config) => resolve_client_id(config)?,
        None => None,
    };
    Ok(Discovered {
        origin: server.origin(),
        server_url: server_url.to_owned(),
        resource: prm.resource,
        issuer: issuer_raw.clone(),
        authorization_endpoint: asm.authorization_endpoint,
        token_endpoint: asm.token_endpoint,
        scopes,
        client_id,
    })
}

/// RFC 8414 metadata for `issuer`, else its OpenID Connect discovery document.
fn server_metadata(
    http: &dyn HttpBackend,
    issuer: &CanonicalUrl,
    stop: &CancelToken,
) -> Result<ServerMetadata, OAuthError> {
    let (origin, path) = (issuer.origin(), issuer.trimmed_path());
    let rfc8414 = format!("{origin}/.well-known/oauth-authorization-server{path}");
    if let (200, body) = fetch(http, &rfc8414, stop)? {
        return read(&rfc8414, &body);
    }
    let oidc = format!("{origin}{path}/.well-known/openid-configuration");
    match fetch(http, &oidc, stop)? {
        (200, body) => read(&oidc, &body),
        (status, _) => Err(OAuthError::Discovery(format!(
            "{rfc8414} and {oidc} answered no metadata (last HTTP {status})"
        ))),
    }
}

/// Whether the metadata's `issuer` is `expected` itself: only the scheme's and host's case and a default port may
/// differ, so a trailing `/` on one side and not the other is a mismatch.
fn same_issuer(named: &str, expected: &str) -> bool {
    // `parse_url` gives an empty path as `/`, so the path is compared as each one wrote it.
    let path = |raw: &str| {
        let rest = raw.split_once("://").map_or("", |(_, rest)| rest);
        rest.find('/').map_or("", |at| &rest[at..]).to_owned()
    };
    match (parse_url(named), parse_url(expected)) {
        (Ok(n), Ok(e)) => {
            e.query.is_none()
                && e.fragment.is_none()
                && n.query.is_none()
                && n.fragment.is_none()
                && n.origin() == e.origin()
                && path(named) == path(expected)
        }
        _ => false,
    }
}

fn read<T: for<'de> Deserialize<'de>>(url: &str, body: &[u8]) -> Result<T, OAuthError> {
    serde_json::from_slice(body)
        .map_err(|e| OAuthError::Discovery(format!("{url} isn't metadata JSON: {e}")))
}

/// One metadata `GET`: its status and body. A redirect, a failed fetch and a body past [`MAX_METADATA_BYTES`] are
/// errors; the request carries no `Authorization`.
fn fetch(
    http: &dyn HttpBackend,
    url: &str,
    stop: &CancelToken,
) -> Result<(u16, Vec<u8>), OAuthError> {
    let request = HttpRequest {
        method: "GET".to_owned(),
        url: url.to_owned(),
        headers: vec![("Accept".to_owned(), "application/json".to_owned())],
        ..Default::default()
    };
    let failed = |e: McpError| OAuthError::Discovery(format!("{url}: {}", e.message));
    if stop.is_cancelled() {
        return Err(failed(McpError::cancelled()));
    }
    let response = http
        .fetch(&request, MAX_METADATA_BYTES, stop)
        .map_err(failed)?;
    if (300..400).contains(&response.status) {
        return Err(OAuthError::Discovery(format!(
            "{url} answered a redirect (HTTP {}), which is not followed",
            response.status
        )));
    }
    if response.body.len() > MAX_METADATA_BYTES {
        return Err(OAuthError::Discovery(format!(
            "{url} answered past {MAX_METADATA_BYTES} bytes"
        )));
    }
    Ok((response.status, response.body))
}

/// The bearer token for `discovered` from `tokens`, bound to the MCP server's origin. No provider, and anything short
/// of a clean `Bearer` value for that origin, is [`OAuthError::AuthRequired`]. The provider is stopped with `stop`, and
/// not asked once it is stopped.
pub fn acquire(
    tokens: Option<&dyn TokenProvider>,
    discovered: &Discovered,
    stop: &CancelToken,
) -> Result<BoundToken, OAuthError> {
    let required = || OAuthError::AuthRequired {
        authorization_endpoint: discovered.authorization_endpoint.clone(),
        resource: discovered.resource.clone(),
        scopes: discovered.scopes.clone(),
        client_id: discovered.client_id.clone(),
    };
    let provider = tokens
        .filter(|_| !stop.is_cancelled())
        .ok_or_else(required)?;
    let applied = provider
        .authorization(discovered, stop)
        .map_err(|_| required())?;
    if !applied.url.is_empty()
        && parse_url(&applied.url).map(|u| u.origin()).ok().as_deref() != Some(&discovered.origin)
    {
        return Err(required());
    }
    let token = bearer(&applied.authorization).ok_or_else(required)?;
    Ok(BoundToken {
        origin: discovered.origin.clone(),
        token: token.to_owned(),
    })
}

/// The token of an `Authorization: Bearer <token>` value, when it is one a header can carry as it stands.
fn bearer(value: &str) -> Option<&str> {
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer")
        && !token.is_empty()
        && token.bytes().all(|b| b.is_ascii_graphic()))
    .then_some(token)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ops::ControlFlow;
    use std::sync::Mutex;

    use serde_json::{Value, json};

    use super::*;
    use crate::backend::HttpChunk;
    use crate::error::ErrorKind;
    use crate::oauth21::parse_www_authenticate;

    const SERVER: &str = "https://mcp.example.com/mcp";
    const TOKEN: &str = "tok-4d1c-very-secret";
    const PRM_URL: &str = "https://mcp.example.com/.well-known/oauth-protected-resource/mcp";
    const ASM_URL: &str = "https://as.example.com/.well-known/oauth-authorization-server";

    type Pages = Vec<(&'static str, (u16, String))>;

    fn prm(resource: &str, servers: &[&str]) -> Value {
        json!({ "resource": resource, "authorization_servers": servers, "scopes_supported": ["mcp:read"] })
    }

    fn asm(issuer: &str, methods: &[&str]) -> Value {
        json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "code_challenge_methods_supported": methods,
        })
    }

    fn stop() -> CancelToken {
        CancelToken::new()
    }

    fn ok(body: &Value) -> (u16, String) {
        (200, body.to_string())
    }

    fn applied(url: &str, value: &str) -> AppliedAuthorization {
        AppliedAuthorization {
            url: url.to_owned(),
            authorization: value.to_owned(),
        }
    }

    /// A backend answering fetches from `pages` (404 for any other URL, an error for all when `refuse`), and a token
    /// provider answering `grant`, or that nobody signed in.
    #[derive(Default)]
    struct Fake {
        pages: HashMap<String, (u16, String)>,
        refuse: bool,
        grant: Option<AppliedAuthorization>,
        fetched: Mutex<Vec<HttpRequest>>,
        asked: Mutex<Vec<Discovered>>,
    }

    impl HttpBackend for Fake {
        fn stream(
            &self,
            request: &HttpRequest,
            _: &CancelToken,
            sink: &mut dyn FnMut(HttpChunk) -> ControlFlow<()>,
        ) -> Result<(), McpError> {
            self.fetched.lock().unwrap().push(request.clone());
            if self.refuse {
                return Err(McpError::new(ErrorKind::NotGranted, "refused by the gate"));
            }
            let (status, body) = self
                .pages
                .get(&request.url)
                .cloned()
                .unwrap_or((404, String::new()));
            let headers = Vec::new();
            if sink(HttpChunk::Head { status, headers }).is_continue() {
                let _ = sink(HttpChunk::Body(body.into_bytes()));
            }
            Ok(())
        }
    }

    impl TokenProvider for Fake {
        fn authorization(
            &self,
            discovered: &Discovered,
            _: &CancelToken,
        ) -> Result<AppliedAuthorization, McpError> {
            self.asked.lock().unwrap().push(discovered.clone());
            self.grant
                .clone()
                .ok_or_else(|| McpError::new(ErrorKind::NotFound, "nobody signed in"))
        }
    }

    /// A [`Fake`] serving `pages`, with [`TOKEN`] to give when `apply`.
    fn fake(pages: Pages, apply: bool) -> Fake {
        Fake {
            pages: pages.into_iter().map(|(u, p)| (u.to_owned(), p)).collect(),
            grant: apply.then(|| applied(SERVER, &format!("Bearer {TOKEN}"))),
            ..Fake::default()
        }
    }

    /// [`super::discover_and_acquire`] through `fake`'s backend and provider.
    fn discover_and_acquire(
        fake: &Fake,
        server_url: &str,
        challenge: Option<&WwwAuthenticateChallenge>,
        oauth: Option<&OAuthConfig>,
        stop: &CancelToken,
    ) -> Result<BoundToken, OAuthError> {
        super::discover_and_acquire(fake, Some(fake), server_url, challenge, oauth, stop)
    }

    fn fetched(fake: &Fake) -> Vec<String> {
        let fetched = fake.fetched.lock().unwrap();
        fetched.iter().map(|request| request.url.clone()).collect()
    }

    fn invoked(fake: &Fake) -> bool {
        !fake.asked.lock().unwrap().is_empty()
    }

    fn pinned() -> OAuthConfig {
        OAuthConfig {
            issuer: Some("https://as.example.com".into()),
            ..Default::default()
        }
    }

    fn standard() -> Pages {
        vec![
            (PRM_URL, ok(&prm(SERVER, &["https://as.example.com"]))),
            (ASM_URL, ok(&asm("https://as.example.com", &[PKCE_METHOD]))),
        ]
    }

    #[test]
    fn unexpected_issuer_is_rejected_before_fetching_metadata_or_applying_credentials() {
        let config = OAuthConfig {
            issuer: Some("https://as.example.com/other-tenant".into()),
            ..Default::default()
        };
        for oauth in [None, Some(&config)] {
            let fake = fake(standard(), true);
            let error = discover_and_acquire(&fake, SERVER, None, oauth, &stop())
                .expect_err("the PRM cannot choose the issuer");
            assert!(error.to_string().contains("issuer"));
            assert_eq!(fetched(&fake).len(), 1);
            assert!(!invoked(&fake));
        }
    }

    #[test]
    fn prm_asm_and_apply_yield_a_token_bound_to_the_servers_origin() {
        let fake = fake(standard(), true);
        let config = OAuthConfig {
            client_metadata_url: Some("https://client.example.com/cimd.json".to_owned()),
            client_secret: Some("client-secret-9f".to_owned()),
            ..pinned()
        };
        let token =
            discover_and_acquire(&fake, SERVER, None, Some(&config), &stop()).expect("a token");
        assert_eq!(
            token,
            BoundToken {
                origin: "https://mcp.example.com".to_owned(),
                token: TOKEN.to_owned()
            }
        );
        assert!(!format!("{token:?}").contains(TOKEN));
        {
            let fetches = fake.fetched.lock().unwrap();
            assert_eq!(fetches.len(), 2);
            for each in fetches.iter() {
                assert_eq!(each.method, "GET");
                assert_eq!(
                    each.headers,
                    [("Accept".to_owned(), "application/json".to_owned())]
                );
            }
        }
        let asked = fake.asked.lock().unwrap();
        assert_eq!(asked.len(), 1);
        assert_eq!(
            asked[0],
            Discovered {
                origin: "https://mcp.example.com".to_owned(),
                server_url: SERVER.to_owned(),
                resource: SERVER.to_owned(),
                issuer: "https://as.example.com".to_owned(),
                authorization_endpoint: "https://as.example.com/authorize".to_owned(),
                token_endpoint: "https://as.example.com/token".to_owned(),
                scopes: vec!["mcp:read".to_owned()],
                client_id: Some("https://client.example.com/cimd.json".to_owned()),
            }
        );
        assert!(!format!("{:?}", asked[0]).contains("client-secret-9f"));
    }

    #[test]
    fn the_oidc_document_is_the_fallback_and_scopes_come_from_the_challenge_first() {
        let fake = fake(
            vec![
                (
                    PRM_URL,
                    ok(&prm(SERVER, &["https://as.example.com/tenant"])),
                ),
                (
                    "https://as.example.com/tenant/.well-known/openid-configuration",
                    ok(&asm(
                        "https://as.example.com/tenant",
                        &["plain", PKCE_METHOD],
                    )),
                ),
            ],
            false,
        );
        let challenge = parse_www_authenticate(r#"Bearer scope="files:read""#).expect("challenge");
        let config = OAuthConfig {
            issuer: Some("https://as.example.com/tenant".into()),
            scopes: vec!["config:scope".to_owned()],
            ..pinned()
        };
        let found =
            discover(&fake, SERVER, Some(&challenge), Some(&config), &stop()).expect("discovers");
        assert_eq!(
            found.authorization_endpoint,
            "https://as.example.com/tenant/authorize"
        );
        assert_eq!(found.scopes, ["files:read"]);
        assert_eq!(
            fetched(&fake),
            [
                PRM_URL,
                "https://as.example.com/.well-known/oauth-authorization-server/tenant",
                "https://as.example.com/tenant/.well-known/openid-configuration",
            ]
        );
        // With no challenge scope the config's come next.
        let found = discover(&fake, SERVER, None, Some(&config), &stop()).expect("discovers");
        assert_eq!(found.scopes, ["config:scope"]);
    }

    #[test]
    fn a_same_origin_resource_metadata_url_is_used_as_given() {
        let url = "https://mcp.example.com/meta/prm.json";
        let fake = fake(
            vec![
                (
                    url,
                    ok(&prm(
                        "https://mcp.example.com/",
                        &["https://as.example.com"],
                    )),
                ),
                (ASM_URL, ok(&asm("https://as.example.com", &[PKCE_METHOD]))),
            ],
            true,
        );
        let challenge = parse_www_authenticate(&format!(r#"Bearer resource_metadata="{url}""#));
        let token =
            discover_and_acquire(&fake, SERVER, challenge.as_ref(), Some(&pinned()), &stop())
                .expect("a token");
        assert_eq!(token.token, TOKEN);
        assert_eq!(fetched(&fake)[0], url);
    }

    #[test]
    fn an_unbound_auth_provider_is_an_actionable_auth_required() {
        let fake = fake(standard(), false);
        let error = discover_and_acquire(&fake, SERVER, None, Some(&pinned()), &stop())
            .expect_err("no provider");
        assert_eq!(
            error,
            OAuthError::AuthRequired {
                authorization_endpoint: "https://as.example.com/authorize".to_owned(),
                resource: SERVER.to_owned(),
                scopes: vec!["mcp:read".to_owned()],
                client_id: None,
            }
        );
    }

    #[test]
    fn an_apply_answer_for_another_origin_or_without_a_clean_bearer_is_auth_required() {
        for (url, value) in [
            ("https://evil.example.com/mcp", format!("Bearer {TOKEN}")),
            (SERVER, "Basic dXNlcjpwYXNz".to_owned()),
            (SERVER, format!("Bearer {TOKEN}\r\nX-Injected: 1")),
            (SERVER, "Bearer ".to_owned()),
        ] {
            let fake = Fake {
                grant: Some(applied(url, &value)),
                ..fake(standard(), false)
            };
            let error = discover_and_acquire(&fake, SERVER, None, Some(&pinned()), &stop())
                .expect_err("refused");
            assert_eq!(error.reason(), "auth_required", "{url} {value:?}");
            assert!(!error.to_string().contains(TOKEN));
        }
    }

    #[test]
    fn discovery_refuses_what_it_must() {
        let good_prm = || (PRM_URL, ok(&prm(SERVER, &["https://as.example.com"])));
        let endpoints = |authorize: &str| json!({ "issuer": "https://as.example.com", "authorization_endpoint": authorize, "token_endpoint": "https://as.example.com/t", "code_challenge_methods_supported": [PKCE_METHOD] });
        let no_methods = json!({ "issuer": "https://as.example.com", "authorization_endpoint": "https://as.example.com/a", "token_endpoint": "https://as.example.com/t" });
        let cases: Vec<(&str, Pages, Option<&str>, &str)> = vec![
            (
                "no PKCE SHA-256",
                vec![
                    good_prm(),
                    (ASM_URL, ok(&asm("https://as.example.com", &["plain"]))),
                ],
                None,
                "pkce_s256_missing",
            ),
            (
                "no methods",
                vec![good_prm(), (ASM_URL, ok(&no_methods))],
                None,
                "pkce_s256_missing",
            ),
            (
                "resource mismatch",
                vec![(
                    PRM_URL,
                    ok(&prm(
                        "https://other.example.com/mcp",
                        &["https://as.example.com"],
                    )),
                )],
                None,
                "resource_mismatch",
            ),
            (
                "resource deeper",
                vec![(
                    PRM_URL,
                    ok(&prm(
                        "https://mcp.example.com/mcp/x",
                        &["https://as.example.com"],
                    )),
                )],
                None,
                "resource_mismatch",
            ),
            (
                "http AS",
                vec![(PRM_URL, ok(&prm(SERVER, &["http://as.example.com"])))],
                None,
                "insecure_url",
            ),
            (
                "metadata AS",
                vec![(PRM_URL, ok(&prm(SERVER, &["https://169.254.169.254"])))],
                None,
                "insecure_url",
            ),
            (
                "private AS",
                vec![(PRM_URL, ok(&prm(SERVER, &["https://10.0.0.1"])))],
                None,
                "insecure_url",
            ),
            (
                "http endpoint",
                vec![
                    good_prm(),
                    (ASM_URL, ok(&endpoints("http://as.example.com/a"))),
                ],
                None,
                "insecure_url",
            ),
            (
                "metadata endpoint",
                vec![
                    good_prm(),
                    (ASM_URL, ok(&endpoints("https://169.254.169.254/a"))),
                ],
                None,
                "insecure_url",
            ),
            (
                "issuer mismatch",
                vec![
                    good_prm(),
                    (
                        ASM_URL,
                        ok(&asm("https://evil.example.com", &[PKCE_METHOD])),
                    ),
                ],
                None,
                "discovery_failed",
            ),
            (
                "no servers",
                vec![(PRM_URL, ok(&prm(SERVER, &[])))],
                None,
                "discovery_failed",
            ),
            ("no PRM", vec![], None, "discovery_failed"),
            (
                "redirect",
                vec![(PRM_URL, (302, String::new()))],
                None,
                "discovery_failed",
            ),
            (
                "AS redirect",
                vec![good_prm(), (ASM_URL, (301, String::new()))],
                None,
                "discovery_failed",
            ),
            (
                "too big",
                vec![(PRM_URL, (200, "x".repeat(MAX_METADATA_BYTES + 1)))],
                None,
                "discovery_failed",
            ),
            (
                "not JSON",
                vec![(PRM_URL, (200, "<html>".to_owned()))],
                None,
                "discovery_failed",
            ),
            (
                "cross-origin resource_metadata",
                vec![],
                Some(
                    r#"Bearer resource_metadata="https://evil.example.com/.well-known/oauth-protected-resource""#,
                ),
                "insecure_url",
            ),
            (
                "http resource_metadata",
                vec![],
                Some(
                    r#"Bearer resource_metadata="http://mcp.example.com/.well-known/oauth-protected-resource""#,
                ),
                "insecure_url",
            ),
            (
                "metadata-ip resource_metadata",
                vec![],
                Some(r#"Bearer resource_metadata="https://169.254.169.254/latest""#),
                "insecure_url",
            ),
        ];
        for (name, pages, challenge, reason) in cases {
            let fake = fake(pages, true);
            let challenge = challenge.and_then(parse_www_authenticate);
            let error =
                discover_and_acquire(&fake, SERVER, challenge.as_ref(), Some(&pinned()), &stop())
                    .expect_err(name);
            assert_eq!(error.reason(), reason, "{name}: {error}");
            assert!(!invoked(&fake), "{name}: no token is asked for");
        }
        // A cross-origin resource_metadata is never fetched.
        let fake = fake(vec![], true);
        let challenge =
            parse_www_authenticate(r#"Bearer resource_metadata="https://evil.example.com/x""#);
        assert!(discover(&fake, SERVER, challenge.as_ref(), Some(&pinned()), &stop()).is_err());
        assert!(fetched(&fake).is_empty());
    }

    #[test]
    fn an_invalid_cimd_url_is_refused_and_a_failed_fetch_is_a_discovery_error() {
        let fake = fake(standard(), true);
        let config = OAuthConfig {
            client_metadata_url: Some("http://client.example.com/cimd.json".to_owned()),
            ..pinned()
        };
        let error =
            discover_and_acquire(&fake, SERVER, None, Some(&config), &stop()).expect_err("cimd");
        assert_eq!(error.reason(), "cimd_invalid");
        assert!(!invoked(&fake));
        let failing = Fake {
            refuse: true,
            ..Fake::default()
        };
        let error =
            discover(&failing, SERVER, None, Some(&pinned()), &stop()).expect_err("fetch fails");
        assert_eq!(error.reason(), "discovery_failed");
        assert!(error.to_string().contains("refused by the gate"), "{error}");
    }

    #[test]
    fn a_loopback_http_server_may_discover_over_loopback_http_only() {
        let local = "http://127.0.0.1:8080/mcp";
        let local_prm = "http://127.0.0.1:8080/.well-known/oauth-protected-resource/mcp";
        let loopback = fake(
            vec![
                (local_prm, ok(&prm(local, &["http://127.0.0.1:8080"]))),
                (
                    "http://127.0.0.1:8080/.well-known/oauth-authorization-server",
                    ok(&asm("http://127.0.0.1:8080", &[PKCE_METHOD])),
                ),
            ],
            false,
        );
        let found = discover(&loopback, local, None, None, &stop()).expect("loopback discovers");
        assert_eq!(found.origin, "http://127.0.0.1:8080");
        let remote = fake(
            vec![(local_prm, ok(&prm(local, &["http://as.example.com"])))],
            false,
        );
        let error = discover(&remote, local, None, None, &stop()).expect_err("remote http");
        assert_eq!(error.reason(), "insecure_url");
        // An https server never downgrades to loopback http.
        let downgraded = fake(
            vec![(PRM_URL, ok(&prm(SERVER, &["http://127.0.0.1:8080"])))],
            false,
        );
        let error =
            discover(&downgraded, SERVER, None, Some(&pinned()), &stop()).expect_err("downgrade");
        assert_eq!(error.reason(), "insecure_url");
    }

    // RFC 8414 3.3 and OpenID Connect discovery require the metadata to name its issuer, and that issuer
    // to be exactly the one asked for.
    #[test]
    fn a_missing_or_trailing_slash_issuer_is_refused() {
        let good_prm = || (PRM_URL, ok(&prm(SERVER, &["https://as.example.com"])));
        let mut unnamed = asm("https://as.example.com", &[PKCE_METHOD]);
        unnamed.as_object_mut().expect("an object").remove("issuer");
        let mut empty = asm("https://as.example.com", &[PKCE_METHOD]);
        empty["issuer"] = json!("");
        let mut slashed = asm("https://as.example.com", &[PKCE_METHOD]);
        slashed["issuer"] = json!("https://as.example.com/");
        let oidc = "https://as.example.com/.well-known/openid-configuration";
        for (name, page) in [
            ("missing", (ASM_URL, ok(&unnamed))),
            ("empty", (ASM_URL, ok(&empty))),
            ("trailing slash", (ASM_URL, ok(&slashed))),
            ("missing in OIDC", (oidc, ok(&unnamed))),
        ] {
            let fake = fake(vec![good_prm(), page], true);
            let error = discover_and_acquire(&fake, SERVER, None, Some(&pinned()), &stop())
                .expect_err(name);
            assert_eq!(error.reason(), "discovery_failed", "{name}: {error}");
            assert!(!invoked(&fake), "{name}: no token is asked for");
        }
        // The reverse: an expected issuer with a trailing slash isn't matched by one without.
        let reverse = fake(
            vec![
                (PRM_URL, ok(&prm(SERVER, &["https://as.example.com/"]))),
                (ASM_URL, ok(&asm("https://as.example.com", &[PKCE_METHOD]))),
            ],
            true,
        );
        let error =
            discover(&reverse, SERVER, None, Some(&pinned()), &stop()).expect_err("mismatch");
        assert_eq!(error.reason(), "discovery_failed", "{error}");
        // Only the scheme's and host's case and a default port may differ.
        let mut cased = asm("https://as.example.com", &[PKCE_METHOD]);
        cased["issuer"] = json!("HTTPS://AS.Example.com:443");
        let normalized = fake(vec![good_prm(), (ASM_URL, ok(&cased))], false);
        assert!(discover(&normalized, SERVER, None, Some(&pinned()), &stop()).is_ok());
    }

    // RFC 9728 3.1, a server below the root falls back to the origin's own metadata on a 404.
    #[test]
    fn a_bare_bearer_challenge_falls_back_to_the_origins_resource_metadata() {
        let root = "https://mcp.example.com/.well-known/oauth-protected-resource";
        let rooted = fake(
            vec![
                (root, ok(&prm(SERVER, &["https://as.example.com"]))),
                (ASM_URL, ok(&asm("https://as.example.com", &[PKCE_METHOD]))),
            ],
            true,
        );
        let challenge = parse_www_authenticate("Bearer").expect("a bare challenge");
        let token =
            discover_and_acquire(&rooted, SERVER, Some(&challenge), Some(&pinned()), &stop())
                .expect("a token");
        assert_eq!(token.token, TOKEN);
        assert_eq!(fetched(&rooted), [PRM_URL, root, ASM_URL]);
        // A failure other than 404 is the answer, with no fallback.
        let failing = fake(vec![(PRM_URL, (500, String::new()))], true);
        assert!(discover(&failing, SERVER, None, Some(&pinned()), &stop()).is_err());
        assert_eq!(fetched(&failing).len(), 1);
    }

    // A stopped request fetches nothing and asks for no token.
    #[test]
    fn a_stopped_token_makes_no_host_call() {
        let fake = fake(standard(), true);
        let stopped = CancelToken::new();
        stopped.cancel();
        let error = discover_and_acquire(&fake, SERVER, None, None, &stopped).expect_err("stopped");
        assert_eq!(error.reason(), "discovery_failed");
        assert!(fetched(&fake).is_empty() && !invoked(&fake));
        // Stopped between discovery and the token, the provider is not asked either.
        let found = discover(&fake, SERVER, None, Some(&pinned()), &stop()).expect("discovers");
        assert!(acquire(Some(&fake), &found, &stopped).is_err());
        assert!(!invoked(&fake));
    }
}
