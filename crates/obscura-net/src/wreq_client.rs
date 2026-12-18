#[cfg(feature = "stealth")]
use std::collections::HashMap;
#[cfg(feature = "stealth")]
use std::error::Error;
#[cfg(feature = "stealth")]
use std::sync::Arc;
#[cfg(feature = "stealth")]
use std::time::Duration;

#[cfg(feature = "stealth")]
use base64::Engine as _;
#[cfg(feature = "stealth")]
use futures_util::StreamExt;
#[cfg(feature = "stealth")]
use sha1::{Digest, Sha1};
#[cfg(feature = "stealth")]
use tokio::sync::RwLock;
#[cfg(feature = "stealth")]
use url::Url;

#[cfg(feature = "stealth")]
use crate::stealth_platform::StealthPlatform;

pub const STEALTH_USER_AGENT: &str = StealthPlatform::Windows.user_agent();
pub const STEALTH_NAVIGATOR_PLATFORM: &str = StealthPlatform::Windows.navigator_platform();
pub const STEALTH_UA_PLATFORM: &str = StealthPlatform::Windows.ua_platform();
pub const STEALTH_UA_PLATFORM_VERSION: &str = StealthPlatform::Windows.ua_platform_version();
#[cfg(feature = "stealth")]
use crate::client::{
    chrome_client_hints, cors_required, env_allows_private_network, error_chain, request_error, fetch_file_url, is_forbidden_ip,
    redirect_taints_origin, request_referrer, response_too_large,
    same_site_context, serialized_request_origin, validate_cors_response, validate_request_mode,
    validate_url, CallbackRegistry, InFlightGuard, ObscuraNetError, RequestCredentials, RequestInfo,
    RequestMode, BodyReadFailure, ResourceRequest, Response, SsrfGuardResolver,
};
#[cfg(feature = "stealth")]
use crate::cookies::{CookieJar, SameSiteContext, same_site};

/// The wreq half of [`SsrfGuardResolver`]. `validate_url` only inspects the
/// host *string*, so on its own it lets a public name that resolves inward
/// straight through — the reqwest client closes that with a `dns_resolver`, and
/// until this impl existed the stealth client did not, which made `--stealth` a
/// downgrade in protection rather than only a change of fingerprint. The
/// deny-set is shared, so the two transports cannot drift apart.
#[cfg(feature = "stealth")]
impl wreq::dns::Resolve for SsrfGuardResolver {
    fn resolve(&self, name: wreq::dns::Name) -> wreq::dns::Resolving {
        let allow = self.allow_private || env_allows_private_network();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| -> Box<dyn Error + Send + Sync> { Box::new(e) })?
                .collect();
            if !allow {
                if let Some(bad) = addrs.iter().find(|sa| is_forbidden_ip(sa.ip())) {
                    return Err(ObscuraNetError::Blocked(format!(
                        "SSRF blocked: '{}' resolves to forbidden address {}",
                        host,
                        bad.ip()
                    )).into());
                }
            }
            let iter: wreq::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

#[cfg(feature = "stealth")]
use crate::wire_writer::WireHeaderWriter;
#[cfg(feature = "stealth")]
use crate::wire_profile::{cross_site_to_top_level, wire_profile, WireClass, WireDestination, WireRequest};

#[cfg(feature = "stealth")]
fn tracker_blocking_enabled(value: Option<&str>) -> bool {
    !matches!(
        value.map(str::trim),
        Some(value) if matches!(value.to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off")
    )
}

#[cfg(feature = "stealth")]
fn is_tracker_blocked(url: &Url, block_trackers: bool) -> bool {
    block_trackers && url.host_str().is_some_and(crate::blocklist::is_blocked)
}

/// The Sec-WebSocket-Accept value a server must answer the handshake key
/// with (RFC 6455): base64 of SHA-1 over key and the protocol GUID. The
/// upgrade is only accepted when it matches, exactly what the tungstenite
/// handshake this dial replaces checked.
#[cfg(feature = "stealth")]
fn websocket_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

#[cfg(feature = "stealth")]
fn wreq_response_header_value<'a>(
    headers: &'a wreq::header::HeaderMap,
    name: &'static str,
    url: &Url,
) -> Result<Option<&'a str>, ObscuraNetError> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ObscuraNetError::Cors(format!(
            "{} returned multiple {} headers",
            url, name
        )));
    }
    first.to_str().map(Some).map_err(|_| {
        ObscuraNetError::Cors(format!("{} returned an invalid {} header", url, name))
    })
}

#[cfg(feature = "stealth")]
fn validate_wreq_cors_response(
    request: &ResourceRequest,
    target: &Url,
    serialized_origin: &str,
    headers: &wreq::header::HeaderMap,
) -> Result<(), ObscuraNetError> {
    if !cors_required(request, target) {
        return Ok(());
    }
    let allow_origin =
        wreq_response_header_value(headers, "access-control-allow-origin", target)?;
    let allow_credentials =
        wreq_response_header_value(headers, "access-control-allow-credentials", target)?;
    validate_cors_response(
        request,
        target,
        serialized_origin,
        allow_origin,
        allow_credentials,
    )
}

#[cfg(feature = "stealth")]
async fn read_wreq_body_limited(
    response: wreq::Response,
    url: &Url,
    limit: usize,
) -> Result<Vec<u8>, ObscuraNetError> {
    let mut body = Vec::new();
    read_wreq_body_into(response, url, limit, &mut body).await.map_err(|failure| failure.error)?;
    Ok(body)
}

#[cfg(feature = "stealth")]
async fn read_wreq_body_into(
    response: wreq::Response,
    url: &Url,
    limit: usize,
    body: &mut Vec<u8>,
) -> Result<(), BodyReadFailure> {
    if response
        .headers()
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .is_some_and(|length| length > limit as u64)
    {
        return Err(BodyReadFailure::failed(response_too_large(url, limit)));
    }

    let capacity = response
        .content_length()
        .and_then(|length| usize::try_from(length).ok())
        .unwrap_or(0)
        .min(limit);
    let stream = response.bytes_stream();
    futures_util::pin_mut!(stream);
    body.reserve_exact(capacity);
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| {
            BodyReadFailure {
                timeout: error.is_timeout(),
                error: ObscuraNetError::Network(format!("Failed to read body: {}", error_chain(&error))),
            }
        })?;
        if chunk.len() > limit.saturating_sub(body.len()) {
            return Err(BodyReadFailure::failed(response_too_large(url, limit)));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(())
}

#[cfg(feature = "stealth")]
fn wire_class_of(resource_type: crate::client::ResourceType) -> WireClass {
    use crate::client::ResourceType;
    match resource_type {
        ResourceType::Document => WireClass::TopLevelNavigation,
        ResourceType::Font => WireClass::Subresource(WireDestination::Font),
        ResourceType::Script => WireClass::Subresource(WireDestination::Script),
        ResourceType::Stylesheet => WireClass::Subresource(WireDestination::Style),
        ResourceType::Image => WireClass::Subresource(WireDestination::Image),
        ResourceType::Xhr | ResourceType::Fetch | ResourceType::Other => WireClass::ScriptFetch,
    }
}

/// Build the request and register the wire hook on it. The client-level
/// order map is empty, so wreq's ConfigService leaves this per-request hook
/// in place and the protocol's writer calls the matching half of it. The
/// conversion goes through `From::from` because wreq::Request has exactly
/// one outward From impl (into http::Request<wreq::Body>); the http crate is
/// not a dependency of this one.
#[cfg(feature = "stealth")]
fn finalize_profiled_hop(
    builder: wreq::RequestBuilder,
    writer: &WireHeaderWriter,
) -> Result<wreq::Request, ObscuraNetError> {
    let built = builder.build().map_err(|e| ObscuraNetError::Network(e.to_string()))?;
    let mut http_request = From::from(built);
    wreq_proto::ext::on_preserve_header(&mut http_request, writer.clone());
    Ok(From::from(http_request))
}

/// The request facts the profiled senders need beyond the header map:
/// everything the wire profile derives the header set and order from. Every
/// sender builds them at its call sites and passes them with the request:
/// the obscura-js fetch route for fetch()/XHR and Runtime.evaluate, the
/// frame loads and the frame subresources routed through op_fetch_url, and
/// the stealth navigation/subresource sender (`fetch_request`), which
/// derives them per redirect hop from its `ResourceRequest`. A sender that
/// passes no facts gets its request built exactly as before.
#[cfg(feature = "stealth")]
#[derive(Clone, Debug)]
pub struct WireFacts {
    /// `WireClass::ScriptFetch` for fetch()/XHR, `IframeNavigation` for a
    /// frame load routed through op_fetch_url, a `Subresource` destination
    /// for the frame's classic scripts and stylesheets.
    pub class: WireClass,
    pub mode: RequestMode,
    pub credentials: RequestCredentials,
    /// The document (initiator environment) the request belongs to, with its
    /// full URL so the profile can build the referer: the calling realm's own
    /// document, the parent document for an iframe navigation, the frame
    /// document for its subresources. `sec-fetch-site`, the referer and the
    /// origin derive from it.
    pub document: Option<Url>,
    /// The top-level document of the page the request belongs to, when the
    /// frame tree knows it. `sec-fetch-storage-access` runs against it, not
    /// against the initiator, so a request from a cross-site iframe that is
    /// same-site to its initiator still carries the header. Without a frame
    /// tree the document stands in.
    pub top_level_document: Option<Url>,
    /// The URL of the response being redirected; `None` on a first hop. The
    /// redirect loops track it, and with it the profile applies the
    /// stricter-of site rule of redirected hops.
    pub previous_url: Option<Url>,
    /// Whether a cross-origin redirect has tainted the request's origin
    /// (tracked by the redirect loops). A tainted hop sends `Origin: null`
    /// where it sends Origin at all and its referer is the document origin
    /// with a slash.
    pub origin_tainted: bool,
    /// Whether the browser itself started this navigation (a command-line
    /// URL, CDP `Page.navigate`). Only such navigations carry
    /// `sec-fetch-user: ?1`; a navigation the page's script started without
    /// a user gesture carries none. The slot exists only in the top-level
    /// navigation tables, so the fact is inert for every other class.
    pub browser_started: bool,
}

#[cfg(feature = "stealth")]
pub struct StealthHttpClient {
    client: Result<wreq::Client, ObscuraNetError>,
    allow_private_network: bool,
    /// Lets `fetch_file_url` read local files. Off by default.
    pub allow_file_access: bool,
    pub block_trackers: bool,
    pub cookie_jar: Arc<CookieJar>,
    pub extra_headers: RwLock<HashMap<String, String>>,
    pub in_flight: Arc<std::sync::atomic::AtomicU32>,
    platform: StealthPlatform,
    user_agent: Option<String>,
    user_agent_hints: Option<(String, String, &'static str)>,
    /// The emulation's default headers (user-agent, the client hints, accept,
    /// accept-encoding, accept-language, the navigation sec-fetch-*). The
    /// client-level insertion stays on, so a sender that builds its request
    /// without facts gets them exactly as the emulation wrote them; a profiled
    /// sender reads `accept-language` here while its `default_headers(false)`
    /// switches the insertion off.
    default_headers: wreq::header::HeaderMap,
    /// The same transport without the client-level total timeout, built
    /// alongside `client`. The disk sink holds its one total deadline itself
    /// (`tokio::time::timeout` around request and write); the client-level
    /// 30 s would silently cap every job at that wall, and a wreq-level
    /// timeout is two-phase (separate counts to the head and over the whole
    /// body), so the sink's requests go out with no wreq deadline at all.
    no_timeout_client: Result<wreq::Client, ObscuraNetError>,
}

/// Scripted fetch exposes these headers before consuming the bounded body.
#[cfg(feature = "stealth")]
pub struct StealthResponseHeaders {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: futures_util::future::BoxFuture<'static, Result<Vec<u8>, ObscuraNetError>>,
}

/// The head of one single request whose body nobody has read yet. Dropping
/// it (the in-flight guard and the raw response with it) closes the request:
/// the socket of an unread body is shut down, which is how a streaming
/// sender aborts a download it no longer wants.
#[cfg(feature = "stealth")]
pub struct StealthStreamHead {
    pub status: u16,
    pub headers: HashMap<String, String>,
    /// The URL the response came from, after this hop's redirect decision.
    pub url: Url,
    pub response: wreq::Response,
    /// Held for its Drop, never read: the request stays counted in
    /// `in_flight` until the caller drops the head or the body.
    #[allow(dead_code)]
    in_flight: InFlightGuard,
}

#[cfg(feature = "stealth")]
impl StealthHttpClient {
    pub fn new(cookie_jar: Arc<CookieJar>) -> Self {
        Self::with_proxy(cookie_jar, None, false)
    }

    /// As [`Self::with_proxy_and_platform`] with the default (Windows) identity.
    pub fn with_proxy(
        cookie_jar: Arc<CookieJar>,
        proxy_url: Option<&str>,
        allow_private_network: bool,
    ) -> Self {
        Self::with_proxy_and_platform(
            cookie_jar,
            proxy_url,
            allow_private_network,
            StealthPlatform::default(),
        )
    }

    /// Builds the client with the Chrome145 emulation of `platform`.
    pub fn with_proxy_and_platform(
        cookie_jar: Arc<CookieJar>,
        proxy_url: Option<&str>,
        allow_private_network: bool,
        platform: StealthPlatform,
    ) -> Self {
        let (client, default_headers) = Self::build_client(proxy_url, allow_private_network, platform, true);
        let (no_timeout_client, _) = Self::build_client(proxy_url, allow_private_network, platform, false);
        Self {
            client,
            no_timeout_client,
            allow_private_network,
            allow_file_access: false,
            block_trackers: tracker_blocking_enabled(
                std::env::var("OBSCURA_BLOCK_TRACKERS").ok().as_deref(),
            ),
            cookie_jar,
            extra_headers: RwLock::new(HashMap::new()),
            in_flight: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            platform,
            user_agent: None,
            user_agent_hints: None,
            default_headers,
        }
    }

    fn build_client(
        proxy_url: Option<&str>,
        allow_private_network: bool,
        platform: StealthPlatform,
        total_timeout: bool,
    ) -> (Result<wreq::Client, ObscuraNetError>, wreq::header::HeaderMap) {
        let proxy = match proxy_url.map(crate::client::stealth_proxy).transpose() {
            Ok(proxy) => proxy,
            Err(error) => return (Err(error), wreq::header::HeaderMap::new()),
        };
        let emulation_opts = wreq_util::Emulation::builder()
            .profile(wreq_util::Profile::Chrome145)
            .platform(platform.wreq())
            .build();
        // Keep the emulation's default headers for the senders, then empty
        // the client-level order map: a non-empty one would make wreq's
        // ConfigService overwrite the per-request wire hook of every request
        // (client/layer/config.rs). The vendored wreq-util builds no order
        // map, so this is a guard, not a change; the TLS and HTTP/2 options
        // of the emulation stay untouched.
        let mut emulation = wreq::IntoEmulation::into_emulation(emulation_opts);
        let default_headers = emulation.headers.clone();
        emulation.orig_headers = wreq::header::OrigHeaderMap::new();

        let mut builder = wreq::Client::builder()
            .emulation(emulation)
            // Read a folded header line (obs-fold) as Chrome does instead of
            // failing the response. Set after `emulation()`, which overwrites
            // `http1_options`; the Chrome profile leaves them unset.
            .http1_options(
                wreq::http1::Http1Options::builder()
                    .allow_obsolete_multiline_headers_in_responses(true)
                    .build(),
            );
        // The client-level total timeout is a wall over the head and the
        // whole body read. Keep it for the page's own requests; the disk
        // sink uses the twin built with `total_timeout` false, because its
        // one deadline is the job's `timeoutMs` (KTD9).
        if total_timeout {
            builder = builder.timeout(Duration::from_secs(30));
        }
        builder = builder
            // SSRF guard: reject hostnames that resolve to a private/loopback
            // IP. Use the same opt-in as the `validate_url` calls below so
            // `--allow-private-network` reaches this transport (#793); the
            // resolver still honours OBSCURA_ALLOW_PRIVATE_NETWORK on its own.
            .dns_resolver(Arc::new(SsrfGuardResolver::new(allow_private_network)))
            .redirect(wreq::redirect::Policy::none());

        // Honor SSL_CERT_FILE / SSL_CERT_DIR in the stealth client too.
        //
        // `client.rs` (the reqwest path) already reads these via `configured_root_paths()` and
        // feeds `add_root_certificate`, so a private CA works there. This client did not, which
        // made the *better-fingerprinted* transport the only one unable to reach hosts behind a
        // private/national CA (measured against a Brazilian government portal whose leaf is
        // issued by an ICP-Brasil intermediate: `--stealth` failed with CERTIFICATE_VERIFY_FAILED
        // while the reqwest path, with SSL_CERT_FILE set, completed the handshake).
        //
        // Two deliberate constraints:
        //
        // 1. `tls_cert_store` is used, NOT `tls_options`. `emulation()` overwrites `tls_options`
        //    wholesale ("This will overwrite the existing configuration"), so setting TLS options
        //    here would silently discard the Chrome fingerprint — the whole point of this client.
        //    `tls_cert_store` is a separate field on the config and composes with emulation.
        //
        // 2. Opt-in only. Supplying a store REPLACES the webpki roots (see `set_cert_store` in
        //    `tls/conn/ext.rs`), it does not add to them. Applying it unconditionally would break
        //    every ordinary site whenever the bundle is incomplete. With neither variable set,
        //    behaviour is byte-for-byte what it was before.
        if crate::client::custom_cert_store_requested(
            std::env::var_os("SSL_CERT_FILE").as_deref(),
            std::env::var_os("SSL_CERT_DIR").as_deref(),
        ) {
            match wreq::tls::trust::CertStore::builder().set_default_paths().build() {
                Ok(store) => builder = builder.tls_cert_store(store),
                Err(error) => tracing::warn!(
                    %error,
                    "SSL_CERT_FILE/SSL_CERT_DIR set but the certificate store failed to build; \
                     continuing with the default roots"
                ),
            }
        }

        if let Some(proxy) = proxy {
            builder = builder.proxy(proxy);
        }

        (
            builder
                .build()
                .map_err(|err| ObscuraNetError::Network(format!("failed to build wreq stealth client: {err}"))),
            default_headers,
        )
    }

    fn client(&self) -> Result<&wreq::Client, ObscuraNetError> {
        self.client.as_ref().map_err(Clone::clone)
    }

    /// The twin transport without the client-level total timeout; see the
    /// field comment. It shares the jar, the identity and the profile with
    /// `client`, only the pool is its own.
    fn no_timeout_client(&self) -> Result<&wreq::Client, ObscuraNetError> {
        self.no_timeout_client.as_ref().map_err(Clone::clone)
    }

    /// The OS family the emulation profile claims.
    pub fn platform(&self) -> StealthPlatform {
        self.platform
    }

    /// Overrides the emulation's User-Agent for every request (`--user-agent`),
    /// with client hints derived from it. `None` keeps the
    /// Chrome145 emulation UA and hints of the chosen platform untouched.
    pub fn with_user_agent(mut self, user_agent: Option<String>) -> Self {
        self.user_agent_hints = user_agent.as_deref().map(chrome_client_hints);
        self.user_agent = user_agent;
        self
    }

    /// Browser-generated requests use the same identity as navigation.
    pub async fn user_agent(&self) -> String {
        self.extra_headers.read().await.iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
            .map(|(_, value)| value.as_str())
            .or(self.user_agent.as_deref())
            .unwrap_or(self.platform.user_agent()).to_string()
    }

    pub async fn fetch(&self, url: &Url) -> Result<Response, ObscuraNetError> {
        self.fetch_with_callbacks(url, None).await
    }

    pub async fn fetch_with_callbacks(
        &self,
        url: &Url,
        callbacks: Option<&CallbackRegistry>,
    ) -> Result<Response, ObscuraNetError> {
        self.fetch_with_profile(url, ResourceRequest::navigation(), callbacks)
            .await
    }

    pub async fn fetch_resource_with_callbacks(
        &self,
        url: &Url,
        request: ResourceRequest,
        callbacks: Option<&CallbackRegistry>,
    ) -> Result<Response, ObscuraNetError> {
        self.fetch_with_profile(url, request, callbacks).await
    }

    /// Continue an intercepted subresource with request-local overrides.
    pub async fn fetch_resource_request_with_callbacks(
        &self, url: &Url, request: ResourceRequest, method: &str,
        body: Option<Vec<u8>>, headers: Option<HashMap<String, String>>,
        callbacks: Option<&CallbackRegistry>,
    ) -> Result<Response, ObscuraNetError> {
        self.fetch_request(url, request, callbacks, method, body, headers).await
    }

    async fn fetch_with_profile(
        &self,
        url: &Url,
        request: ResourceRequest,
        callbacks: Option<&CallbackRegistry>,
    ) -> Result<Response, ObscuraNetError> {
        self.fetch_request(url, request, callbacks, "GET", None, None).await
    }

    /// Continue a navigation without changing another page's headers or pool.
    pub async fn fetch_navigation_request(
        &self, url: &Url, method: &str, body: Option<Vec<u8>>,
        headers: Option<HashMap<String, String>>, callbacks: Option<&CallbackRegistry>,
    ) -> Result<Response, ObscuraNetError> {
        self.fetch_navigation_request_from_document(url, method, body, headers, None, callbacks).await
    }

    /// Fetch a navigation with an optional owning document, retaining it across redirects.
    pub async fn fetch_navigation_request_from_document(
        &self, url: &Url, method: &str, body: Option<Vec<u8>>,
        headers: Option<HashMap<String, String>>, initiator: Option<&Url>,
        callbacks: Option<&CallbackRegistry>,
    ) -> Result<Response, ObscuraNetError> {
        let request = initiator.map(ResourceRequest::navigation_from_document)
            .unwrap_or_else(ResourceRequest::navigation);
        self.fetch_request(url, request, callbacks, method, body, headers).await
    }

    /// Navigation and subresources. Every hop is built from the wire profile
    /// of its class with the facts the request carries: `default_headers(false)`
    /// removes the emulation defaults together, the profile supplies the
    /// values, the caller's headers keep their spelling and the hook rewrites
    /// the head into the measured order for whichever protocol the pooled
    /// connection speaks.
    async fn fetch_request(
        &self, url: &Url, request: ResourceRequest, callbacks: Option<&CallbackRegistry>,
        method: &str, mut body: Option<Vec<u8>>, mut request_headers: Option<HashMap<String, String>>,
    ) -> Result<Response, ObscuraNetError> {
        let mut method = wreq::Method::from_bytes(method.as_bytes())
            .map_err(|error| ObscuraNetError::Network(error.to_string()))?;
        validate_url(url, self.allow_private_network)?;
        validate_request_mode(&request, url)?;
        let document_request = crate::DocumentRequest::claim(request.resource_type);
        if url.scheme() == "file" {
            return fetch_file_url(url, request.max_response_bytes, self.allow_file_access).await;
        }

        let mut current_url = url.clone();

        if is_tracker_blocked(&current_url, self.block_trackers) {
            tracing::debug!("Blocked tracker: {}", current_url);
            return Ok(Response {
                status: 0,
                url: current_url,
                headers: HashMap::new(),
                body: Vec::new(),
                redirected_from: Vec::new(),
            });
        }

        let mut redirects = Vec::new();
        let mut redirect_tainted = false;
        let mut referrer = request.referrer.clone().or_else(|| request.initiator.clone());
        let mut request_callback_fired = false;
        // A navigation route given no initiator document was started by the
        // browser itself (a command-line URL, CDP Page.navigate, the
        // interception continuation of one); the script-started routes always
        // pass the initiating document. That is what sec-fetch-user ?1
        // reports, and the slot only exists in the top-level navigation
        // tables, so the fact is inert for the other classes.
        let browser_started = request.initiator.is_none();
        let wire_class = wire_class_of(request.resource_type);

        // Follow up to 20 redirects (Fetch spec + the reqwest path): 0..=20 makes
        // 21 requests, so the 20th hop is followed and only the 21st fails.
        for _ in 0..=20 {
            validate_request_mode(&request, &current_url)?;

            let extra_headers = self.extra_headers.read().await;
            let supplied = request_headers.as_ref();
            let effective_headers = supplied.unwrap_or(&extra_headers);
            // Origin is a forbidden browser request header: derived from the
            // document by the profile, never taken from a caller, matching
            // the plain transport.
            let mut caller: Vec<(String, String)> = effective_headers.iter()
                .filter(|(name, _)| !name.eq_ignore_ascii_case("origin"))
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect();
            // The maps iterate in random order and a header outside the table
            // leaves in map order: sorted by name, one request writes the same
            // head on every run.
            caller.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
            if body.is_some() {
                if method == wreq::Method::POST && !caller.iter().any(|(name, _)| name.eq_ignore_ascii_case("content-type")) {
                    caller.push(("content-type".into(), "application/x-www-form-urlencoded".into()));
                }
            }
            let cookie_context = if request.sends_credentials_to(&current_url) {
                Some(same_site_context(
                    &request,
                    &current_url,
                    matches!(method, wreq::Method::GET | wreq::Method::HEAD),
                ))
            } else {
                None
            };
            let request_origin = serialized_request_origin(&request, redirect_tainted);
            let tracked_referer = request_referrer(referrer.as_ref(), &current_url);
            // The profile's referer carries the taint rule (document origin
            // with a slash on a tainted request). Untainted hops keep the
            // upstream computation, so a module dependency still refers to
            // its importing module while sec-fetch-site and the origin stay
            // relative to the owning document.
            let hop_referer = if redirect_tainted {
                None
            } else {
                tracked_referer.clone()
            };
            if let Some(referer) = &hop_referer {
                caller.push(("referer".into(), referer.clone()));
                caller.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
            }
            let facts = WireFacts {
                class: wire_class,
                mode: request.mode,
                credentials: request.credentials,
                document: request.initiator.clone(),
                top_level_document: request.top_level_document.clone(),
                previous_url: redirects.last().cloned(),
                origin_tainted: redirect_tainted,
                browser_started,
            };
            let hop_body: &[u8] = body.as_deref().unwrap_or_default();
            let (req_builder, writer) = self
                .profiled_hop(&method, &current_url, &caller, hop_body, cookie_context, &facts)
                .await?;

            let request_info = RequestInfo {
                url: current_url.clone(),
                method: method.to_string(),
                headers: effective_headers.clone(),
                resource_type: request.resource_type,
            };

            drop(extra_headers);
            if !request_callback_fired {
                if let Some(callbacks) = callbacks {
                    callbacks.fire_request(&request_info).await;
                }
                request_callback_fired = true;
            }

            let in_flight = InFlightGuard::new(&self.in_flight);
            let client = self.client()?;
            let retry_builder = if method == wreq::Method::GET {
                req_builder.try_clone()
            } else {
                None
            };
            let built_request = finalize_profiled_hop(req_builder, &writer)?;
            let resp = match client.execute(built_request).await {
                Err(error) if error.is_connection_reset() => {
                    let retry = retry_builder
                        .and_then(|builder| finalize_profiled_hop(builder, &writer).ok());
                    match retry {
                        Some(retry) => {
                            tracing::debug!(%current_url, "retrying GET after connection reset");
                            client.execute(retry).await
                        }
                        None => Err(error),
                    }
                }
                result => result,
            }.map_err(|e| {
                request_error(&current_url, &e)
            })?;

            let status = resp.status();
            validate_wreq_cors_response(
                &request,
                &current_url,
                &request_origin,
                resp.headers(),
            )?;

            if request.sends_credentials_to(&current_url) {
                for val in resp.headers().get_all("set-cookie") {
                    if let Ok(s) = val.to_str() {
                        self.cookie_jar.set_cookie(s, &current_url);
                    }
                }
            }

            let mut response_headers: HashMap<String, String> = HashMap::new();
            for (k, v) in resp.headers().iter() {
                crate::client::merge_response_header(
                    &mut response_headers,
                    k.as_str().to_lowercase(),
                    v.to_str().unwrap_or("").to_string(),
                );
            }

            if status.is_redirection() {
                if let Some(location) = resp.headers().get("location") {
                    let location_str = location.to_str().map_err(|_| {
                        ObscuraNetError::Network("Invalid redirect Location".into())
                    })?;
                    let next_url = current_url.join(location_str).map_err(|e| {
                        ObscuraNetError::Network(format!("Invalid redirect URL: {}", e))
                    })?;
                    validate_url(&next_url, self.allow_private_network)?;
                    validate_request_mode(&request, &next_url)?;
                    referrer = tracked_referer.as_deref().map(Url::parse).transpose()
                        .map_err(|error| ObscuraNetError::Network(format!("Invalid redirect referrer: {error}")))?;
                    redirect_tainted |=
                        redirect_taints_origin(&request, &current_url, &next_url);
                    if next_url.origin() != current_url.origin() {
                        if let Some(headers) = request_headers.as_mut() {
                            headers.retain(|name, _| !name.eq_ignore_ascii_case("authorization"));
                        }
                    }
                    redirects.push(current_url.clone());
                    current_url = next_url;
                    if (status.as_u16() == 303 && method != wreq::Method::GET && method != wreq::Method::HEAD)
                        || (matches!(status.as_u16(), 301 | 302) && method == wreq::Method::POST) {
                        method = wreq::Method::GET; body = None;
                        if let Some(headers) = request_headers.as_mut() {
                            headers.retain(|name, _| !matches!(name.to_ascii_lowercase().as_str(),
                                "content-type" | "content-encoding" | "content-language" | "content-location" | "content-length"));
                        }
                    }
                    continue;
                }
            }

            let response = Response {
                url: current_url,
                status: status.as_u16(),
                headers: response_headers,
                body: Vec::new(),
                redirected_from: redirects,
            };
            let mut captured = document_request.response(response, method.as_str(), tracked_referer.as_deref().unwrap_or(""));
            let read = {
                let response = captured.get_mut();
                read_wreq_body_into(resp, &response.url, request.max_response_bytes, &mut response.body).await
            };
            if let Err(failure) = read {
                captured.failed(failure.timeout);
                return Err(failure.error);
            }
            captured.complete();
            drop(in_flight);
            if let Some(callbacks) = callbacks {
                callbacks.fire_response(&request_info, captured.get()).await;
            }
            return Ok(captured.finish());
        }

        Err(ObscuraNetError::TooManyRedirects(url.to_string()))
    }

    /// One request with no redirect following, for scripted fetch()/XHR. The
    /// caller supplies the Fetch credentials decision for this redirect hop,
    /// while this method preserves the Chrome transport fingerprint.
    pub async fn send_single(
        &self,
        method: &str,
        url: &Url,
        headers: &HashMap<String, String>,
        body: &[u8],
        send_cookies: bool,
        store_cookies: bool,
    ) -> Result<Response, ObscuraNetError> {
        self.send_single_with_context(
            method,
            url,
            headers,
            body,
            send_cookies.then_some(SameSiteContext::SameSite),
            store_cookies,
        )
        .await
    }

    /// One request with an explicit cookie site context. Scripted fetch/XHR
    /// uses this so Strict and Lax cookies cannot leak cross-site.
    pub async fn send_single_with_context(
        &self,
        method: &str,
        url: &Url,
        headers: &HashMap<String, String>,
        body: &[u8],
        cookie_context: Option<SameSiteContext>,
        store_cookies: bool,
    ) -> Result<Response, ObscuraNetError> {
        let response = self.send_single_headers_with_context(
            method, url, headers, body, cookie_context, store_cookies, 64 * 1024 * 1024, None,
        ).await?;
        Ok(Response {
            url: url.clone(), status: response.status, headers: response.headers,
            body: response.body.await?, redirected_from: Vec::new(),
        })
    }

    /// The CORS preflight of a scripted fetch(): one OPTIONS request of the
    /// preflight class, built from the wire profile, with the proxy and the
    /// SSRF policy of this client like every other request. The caller
    /// supplies the two access-control values and the profile facts; the body
    /// is empty, no cookie travels in either direction and redirects are not
    /// followed (a redirected preflight answer fails the fetch, per the
    /// Fetch spec's redirect handling of the preflight response).
    pub async fn send_preflight(
        &self,
        url: &Url,
        access_control_request_method: &str,
        access_control_request_headers: Option<&str>,
        facts: &WireFacts,
    ) -> Result<StealthResponseHeaders, ObscuraNetError> {
        let mut headers: HashMap<String, String> = HashMap::new();
        headers.insert(
            "Access-Control-Request-Method".to_string(),
            access_control_request_method.to_string(),
        );
        if let Some(names) = access_control_request_headers {
            headers.insert("Access-Control-Request-Headers".to_string(), names.to_string());
        }
        // The preflight's own body is empty and its response body is never
        // read; the cap bounds a read nobody performs.
        self.send_single_headers_with_context(
            "OPTIONS", url, &headers, &[], None, false, 64 * 1024 * 1024, Some(facts),
        )
        .await
    }

    /// Preserve request policy and cookie handling while deferring body reads.
    ///
    /// With `facts` (fetch()/XHR and Runtime.evaluate) the request leaves with
    /// the Chromium wire profile of its class: `default_headers(false)` removes
    /// the emulation defaults together, every profile-owned header carries the
    /// profile's value, the caller's headers keep the spelling the caller used
    /// and sit at the measured anchor slot, and a registered
    /// [`WireHeaderWriter`] rewrites the head at write time into the measured
    /// order for whichever protocol the pooled connection speaks. Without
    /// `facts` (the internal loads and any other caller) the request is built
    /// exactly as before: the emulation defaults stay on at the client level
    /// and no wire hook is registered, so the head is byte-identical to the
    /// pre-profile transport. Redirects are not followed here; the caller
    /// loops and every hop goes through its facts again.
    pub async fn send_single_headers_with_context(
        &self,
        method: &str,
        url: &Url,
        headers: &HashMap<String, String>,
        body: &[u8],
        cookie_context: Option<SameSiteContext>,
        store_cookies: bool,
        max_body_bytes: usize,
        facts: Option<&WireFacts>,
    ) -> Result<StealthResponseHeaders, ObscuraNetError> {
        if is_tracker_blocked(url, self.block_trackers) {
            tracing::debug!("Blocked tracker: {}", url);
            return Ok(StealthResponseHeaders {
                status: 0,
                headers: HashMap::new(),
                body: Box::pin(async { Ok(Vec::new()) }),
            });
        }

        let req_method = method
            .parse::<wreq::Method>()
            .map_err(|e| ObscuraNetError::Network(format!("invalid method '{}': {}", method, e)))?;
        let request = match facts {
            Some(facts) => {
                self.build_profiled_single(&req_method, url, headers, body, cookie_context, facts).await?
            }
            None => self.build_legacy_single(&req_method, url, headers, body, cookie_context).await?,
        };
        // A profiled request's answer reaches the page's CORS checks, which
        // the plain transport hands one merged value per header.
        self.execute_single(request, url, store_cookies, max_body_bytes, facts.is_some())
            .await
    }

    /// Today's request build: emulation defaults from the client level, caller
    /// and extra headers appended, no wire hook.
    async fn build_legacy_single(
        &self,
        req_method: &wreq::Method,
        url: &Url,
        headers: &HashMap<String, String>,
        body: &[u8],
        cookie_context: Option<SameSiteContext>,
    ) -> Result<wreq::Request, ObscuraNetError> {
        let mut req = self.client()?.request(req_method.clone(), url.as_str());

        if let Some(context) = cookie_context {
            let cookie_header = self.cookie_jar.get_cookie_header_in_context(url, context);
            if !cookie_header.is_empty() {
                req = req.header("cookie", &cookie_header);
            }
        }
        let extra_headers = self.extra_headers.read().await;
        let header_ua = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("user-agent")).map(|(_, v)| v.as_str())
            .or_else(|| extra_headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("user-agent")).map(|(_, v)| v.as_str()));
        if let Some(ua) = header_ua.or(self.user_agent.as_deref()) {
            let computed_hints = header_ua.map(chrome_client_hints);
            req = req.header("user-agent", ua);
            if let Some((brands, platform, mobile)) = computed_hints.as_ref().or(self.user_agent_hints.as_ref()) {
                for (name, value) in [
                    ("sec-ch-ua", brands.as_str()),
                    ("sec-ch-ua-platform", platform.as_str()),
                    ("sec-ch-ua-mobile", *mobile),
                ] {
                    if !headers.keys().chain(extra_headers.keys()).any(|key| key.eq_ignore_ascii_case(name)) {
                        req = req.header(name, value);
                    }
                }
            }
        }
        for (k, v) in extra_headers.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("user-agent")) {
            if (k.eq_ignore_ascii_case("sec-ch-ua") || k.eq_ignore_ascii_case("sec-ch-ua-platform")
                || k.eq_ignore_ascii_case("sec-ch-ua-mobile"))
                && headers.keys().any(|name| name.eq_ignore_ascii_case(k)) {
                continue;
            }
            req = req.header(k.as_str(), v.as_str());
        }
        drop(extra_headers);
        for (k, v) in headers.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("user-agent")) {
            req = req.header(k.as_str(), v.as_str());
        }
        if !body.is_empty() {
            req = req.body(body.to_vec());
        }
        req.build().map_err(|e| ObscuraNetError::Network(e.to_string()))
    }

    /// The profiled per-hop build: `default_headers(false)`, the profile's
    /// values, the caller's headers at the caller's spelling, the jar's
    /// cookie, and the wire writer that rewrites the head into the measured
    /// order. The builder and the writer come back separately so a sender
    /// that follows redirects can finalize a retry build of the same hop.
    /// `caller` is the final caller list, already deduplicated and sorted:
    /// set_extra_headers headers are caller headers, the caller map wins over
    /// the extras, and the jar's cookie is the only cookie (a caller cookie
    /// only fills in when the jar yields none, which interception rewrites
    /// can produce).
    async fn profiled_hop(
        &self,
        req_method: &wreq::Method,
        url: &Url,
        caller: &[(String, String)],
        body: &[u8],
        cookie_context: Option<SameSiteContext>,
        facts: &WireFacts,
    ) -> Result<(wreq::RequestBuilder, WireHeaderWriter), ObscuraNetError> {
        let header_ua = caller
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
            .map(|(_, v)| v.as_str())
            .or(self.user_agent.as_deref())
            .unwrap_or(self.platform.user_agent())
            .to_string();
        let accept_language = self.default_headers.get("accept-language")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("en-US,en;q=0.9")
            .to_string();
        let mut cookie_value = cookie_context
            .map(|context| self.cookie_jar.get_cookie_header_in_context(url, context))
            .unwrap_or_default();
        if cookie_value.is_empty() && facts.class != WireClass::Preflight {
            // The preflight class carries no cookie: Chromium sends none and
            // its measured table has no slot for one, so even a caller cookie
            // (an interception rewrite can produce one) stays off it.
            cookie_value = caller
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("cookie"))
                .map(|(_, value)| value.clone())
                .unwrap_or_default();
        }
        // sec-fetch-storage-access runs against the top-level site of the
        // page, per hop against the hop URL.
        let cross_site_to_top_level_site = cross_site_to_top_level(
            facts.top_level_document.as_ref(),
            facts.document.as_ref(),
            url,
        );
        // A method that frames a body carries content-length even with an
        // empty one; the HTTP stack writes the header for it.
        let has_body =
            !body.is_empty() || !matches!(*req_method, wreq::Method::GET | wreq::Method::HEAD);
        let caller_names: Vec<&str> = caller.iter().map(|(name, _)| name.as_str()).collect();
        let wire_request = WireRequest {
            class: facts.class,
            mode: facts.mode,
            credentials: facts.credentials,
            url,
            document: facts.document.as_ref(),
            method: req_method.as_str(),
            browser_started: facts.browser_started,
            has_body,
            previous_url: facts.previous_url.as_ref(),
            origin_tainted: facts.origin_tainted,
            user_agent: &header_ua,
            accept_language: &accept_language,
            has_cookie: !cookie_value.is_empty(),
            cross_site_to_top_level_site,
            caller_headers: &caller_names,
        };
        let profile = wire_profile(&wire_request);

        let mut req = self
            .client()?
            .request(req_method.clone(), url.as_str())
            .default_headers(false);
        for (name, value) in &profile.values {
            req = req.header(*name, value.as_str());
        }
        for (name, value) in caller {
            if name.eq_ignore_ascii_case("cookie") {
                continue;
            }
            req = req.header(name.as_str(), value.as_str());
        }
        if !cookie_value.is_empty() {
            req = req.header("cookie", &cookie_value);
        }
        if !body.is_empty() {
            req = req.body(body.to_vec());
        }
        let writer = WireHeaderWriter::new(
            profile.order_h1.iter().map(|name| name.to_string()).collect(),
            profile.order.iter().map(|name| name.to_string()).collect(),
        );
        Ok((req, writer))
    }

    /// The profiled request build of one no-redirect request: the caller
    /// list from the request headers plus the client extras, then
    /// [`Self::profiled_hop`] finalized into a built request.
    async fn build_profiled_single(
        &self,
        req_method: &wreq::Method,
        url: &Url,
        headers: &HashMap<String, String>,
        body: &[u8],
        cookie_context: Option<SameSiteContext>,
        facts: &WireFacts,
    ) -> Result<wreq::Request, ObscuraNetError> {
        let extra_headers = self.extra_headers.read().await;
        let mut caller: Vec<(String, String)> = Vec::new();
        for (name, value) in headers.iter().chain(extra_headers.iter()) {
            if caller.iter().any(|(seen, _)| seen.eq_ignore_ascii_case(name)) {
                continue;
            }
            caller.push((name.clone(), value.clone()));
        }
        // The maps iterate in random order and a header outside the table
        // leaves in map order: sorted by name, one request writes the same
        // head on every run.
        caller.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
        drop(extra_headers);
        let (builder, writer) = self
            .profiled_hop(req_method, url, &caller, body, cookie_context, facts)
            .await?;
        finalize_profiled_hop(builder, &writer)
    }

    /// Send one built single request and defer the bounded body read. With
    /// `merge_headers` a repeated response header line is folded into one
    /// comma-separated value (RFC 9110 section 5.3), as the plain client
    /// does; without it the map keeps the last line, as it always did.
    async fn execute_single(
        &self,
        request: wreq::Request,
        url: &Url,
        store_cookies: bool,
        max_body_bytes: usize,
        merge_headers: bool,
    ) -> Result<StealthResponseHeaders, ObscuraNetError> {
        let in_flight = InFlightGuard::new(&self.in_flight);
        let resp = self.client()?.execute(request).await.map_err(|e| {
            request_error(url, &e)
        })?;

        let status = resp.status();
        if store_cookies {
            for val in resp.headers().get_all("set-cookie") {
                if let Ok(s) = val.to_str() {
                    self.cookie_jar.set_cookie(s, url);
                }
            }
        }
        let mut response_headers: HashMap<String, String> = HashMap::new();
        for (k, v) in resp.headers().iter() {
            let (name, value) = (k.as_str().to_lowercase(), v.to_str().unwrap_or("").to_string());
            if merge_headers {
                crate::client::merge_response_header(&mut response_headers, name, value);
            } else {
                response_headers.insert(name, value);
            }
        }
        let body_url = url.clone();
        Ok(StealthResponseHeaders {
            status: status.as_u16(),
            headers: response_headers,
            body: Box::pin(async move {
                let _in_flight = in_flight;
                read_wreq_body_limited(resp, &body_url, max_body_bytes).await
            }),
        })
    }

    /// The page's WebSocket handshake as an HTTP/1.1 Upgrade through this
    /// client, so it leaves with the page's TLS identity, its proxy and its
    /// cookie jar. The head is the wire profile's WebSocketHandshake class;
    /// the caller gives the handshake URL, the page document whose origin
    /// the request carries (its serialization, `null` included, when the
    /// document has no origin), and the base64 `Sec-WebSocket-Key`. The jar
    /// cookie rides in the SameSite context of the URL, like on every other
    /// request. Chromium 159 sends the handshake over HTTP/1.1 even to a
    /// site that speaks HTTP/2, so the request forces that version; an
    /// answer that is not a proper upgrade is an error. The returned stream
    /// feeds tokio-tungstenite's `WebSocketStream::from_raw_socket`.
    ///
    /// This fork does not offer `sec-websocket-extensions`: the tungstenite
    /// in the tree has no permessage-deflate, so advertising it would accept
    /// an extension no decoder exists for. That is the handshake's one
    /// accepted deviation from Chromium, and the signature stand excludes
    /// the header by name for exactly that reason.
    pub async fn websocket_handshake(
        &self,
        url: &Url,
        document: Option<&Url>,
        key: &str,
    ) -> Result<wreq::Upgraded, ObscuraNetError> {
        if is_tracker_blocked(url, self.block_trackers) {
            return Err(ObscuraNetError::Blocked(format!(
                "WebSocket host is a blocked tracker: {url}"
            )));
        }
        // ws and wss travel as http and https on the request line: the
        // connector is shaped for those schemes and the upgrade comes back
        // over the same connection, so Host, Origin and the jar lookups see
        // the same authority either way.
        let mut request_url = url.clone();
        let wire_scheme = match url.scheme() {
            "ws" => "http",
            "wss" => "https",
            other => {
                return Err(ObscuraNetError::Network(format!(
                    "WebSocket scheme '{other}' cannot be dialled through the stealth client"
                )));
            }
        };
        request_url
            .set_scheme(wire_scheme)
            .map_err(|_| ObscuraNetError::Network("WebSocket URL has no valid scheme".to_string()))?;
        let origin = document
            .map(|document| document.origin().ascii_serialization())
            .unwrap_or_else(|| "null".to_string());
        // The jar's same-site rule compares http against http (and https
        // against https), so the context rides on the converted URL, not on
        // the ws spelling.
        let cookie_context =
            if document.is_some_and(|document| same_site(document, &request_url)) {
                SameSiteContext::SameSite
            } else {
                SameSiteContext::CrossSite
            };
        let headers: HashMap<String, String> = HashMap::from([
            ("origin".to_string(), origin),
            ("sec-websocket-key".to_string(), key.to_string()),
        ]);
        let facts = WireFacts {
            class: WireClass::WebSocketHandshake,
            mode: RequestMode::NoCors,
            credentials: RequestCredentials::Omit,
            document: document.cloned(),
            top_level_document: None,
            previous_url: None,
            origin_tainted: false,
            browser_started: false,
        };
        let mut request = self
            .build_profiled_single(
                &wreq::Method::GET,
                &request_url,
                &headers,
                &[],
                Some(cookie_context),
                &facts,
            )
            .await?;
        *request.version_mut() = Some(wreq::Version::HTTP_11);
        let _in_flight = InFlightGuard::new(&self.in_flight);
        let response = self
            .client()?
            .execute(request)
            .await
            .map_err(|e| request_error(&request_url, &e))?;
        if response.status().as_u16() != 101 {
            return Err(ObscuraNetError::Network(format!(
                "WebSocket handshake failed: unexpected status {}",
                response.status()
            )));
        }
        let connection_upgrades = response
            .headers()
            .get("connection")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.to_ascii_lowercase().contains("upgrade"));
        let upgrades_websocket = response
            .headers()
            .get("upgrade")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
        let accept_matches = response
            .headers()
            .get("sec-websocket-accept")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value == websocket_accept(key));
        if !connection_upgrades || !upgrades_websocket || !accept_matches {
            return Err(ObscuraNetError::Network(
                "WebSocket handshake response is not a websocket upgrade".to_string(),
            ));
        }
        // Stored under the converted URL, like the lookup above: the jar's
        // secure-context rule knows http and https, not wss, and a `Secure`
        // or `__Secure-` cookie of the handshake answer must survive it.
        for val in response.headers().get_all("set-cookie") {
            if let Ok(s) = val.to_str() {
                self.cookie_jar.set_cookie(s, &request_url);
            }
        }
        response.upgrade().await.map_err(|e| {
            ObscuraNetError::Network(format!("WebSocket upgrade failed: {}", error_chain(&e)))
        })
    }

    pub async fn set_extra_headers(&self, headers: HashMap<String, String>) {
        *self.extra_headers.write().await = headers;
    }

    /// The client's own private-network opt-in (the flag of the context that
    /// built it); env `OBSCURA_ALLOW_PRIVATE_NETWORK` applies on top at every
    /// check, as everywhere else in this client.
    pub fn allow_private_network(&self) -> bool {
        self.allow_private_network
    }

    /// One profiled single request whose body is still unread, for senders
    /// that stream the body themselves (the disk sink). The head and the raw
    /// response go back without any body read here, so a large body never
    /// collects in this client; the in-flight guard travels with the head,
    /// keeping the request counted until the caller drops it. Redirects are
    /// not followed; the caller loops and every hop goes through its facts
    /// again, exactly as in [`Self::send_single_headers_with_context`].
    pub async fn send_single_streaming_with_context(
        &self,
        method: &str,
        url: &Url,
        headers: &HashMap<String, String>,
        body: &[u8],
        cookie_context: Option<SameSiteContext>,
        store_cookies: bool,
        facts: &WireFacts,
    ) -> Result<StealthStreamHead, ObscuraNetError> {
        if is_tracker_blocked(url, self.block_trackers) {
            tracing::debug!("Blocked tracker: {}", url);
            return Err(ObscuraNetError::Blocked(format!("Blocked tracker: {url}")));
        }
        let req_method = method
            .parse::<wreq::Method>()
            .map_err(|e| ObscuraNetError::Network(format!("invalid method '{method}': {e}")))?;
        let request = self
            .build_profiled_single(&req_method, url, headers, body, cookie_context, facts)
            .await?;
        let in_flight = InFlightGuard::new(&self.in_flight);
        // The no-timeout twin: the streaming caller (the disk sink) holds
        // the one total deadline itself.
        let resp = self
            .no_timeout_client()?
            .execute(request)
            .await
            .map_err(|e| request_error(url, &e))?;
        let status = resp.status();
        if store_cookies {
            for val in resp.headers().get_all("set-cookie") {
                if let Ok(s) = val.to_str() {
                    self.cookie_jar.set_cookie(s, url);
                }
            }
        }
        let response_headers: HashMap<String, String> = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_lowercase(), v.to_str().unwrap_or("").to_string()))
            .collect();
        Ok(StealthStreamHead {
            status: status.as_u16(),
            headers: response_headers,
            url: url.clone(),
            response: resp,
            in_flight,
        })
    }

    pub fn active_requests(&self) -> u32 {
        self.in_flight.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn is_network_idle(&self) -> bool {
        self.active_requests() == 0
    }
}

#[cfg(all(test, feature = "stealth"))]
mod tests {
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use url::Url;

    use super::{
        StealthHttpClient, WireFacts, is_tracker_blocked, tracker_blocking_enabled,
        websocket_accept,
    };
    use crate::client::{
        ObscuraNetError, RequestCredentials, RequestMode, ResourceRequest, ResourceType,
        SsrfGuardResolver,
    };
    use crate::cookies::CookieJar;
    use crate::cookies::SameSiteContext;
    use crate::stealth_platform::StealthPlatform;
    use crate::wire_profile::WireClass;
    use wreq::dns::{Name, Resolve};

    // The identity the signature stand hands the engine: a Chrome 159 UA, the
    // major the measured client-hints table covers.
    const UA_159: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/159.0.0.0 Safari/537.36";
    const SEC_CH_UA_159: &str = "\"Chromium\";v=\"159\", \"Not/A)Brand\";v=\"8\"";
    const LANG: &str = "en-US,en;q=0.9";
    // The document accept the profile owns: Chromium's string with jxl and
    // avif, not the upstream one.
    const DOCUMENT_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7";
    const IMAGE_ACCEPT: &str =
        "image/jxl,image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8";

    /// One raw HTTP/1.1 listener that reads exactly one request head and
    /// answers `ok`, like the wire fixtures above. `host` picks the loopback
    /// address (127.0.0.1 for the page's own site, 127.0.0.2 for a genuinely
    /// cross-site target, the way the stand distinguishes the two).
    /// `response_headers` go into the response head verbatim, so a CORS-mode
    /// class can pass the response check the senders run.
    fn head_fixture_with(host: &str, response_headers: &str) -> (url::Url, std::thread::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind(format!("{host}:0")).unwrap();
        let url = url::Url::parse(&format!("http://{}/x", listener.local_addr().unwrap())).unwrap();
        let response_headers = response_headers.to_string();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut bytes = [0; 4096];
            while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                let n = Read::read(&mut socket, &mut bytes).unwrap();
                assert!(n > 0);
                request.extend_from_slice(&bytes[..n]);
            }
            let head = format!("HTTP/1.1 200 OK\r\n{response_headers}Content-Length: 2\r\nConnection: close\r\n\r\nok");
            Write::write_all(&mut socket, head.as_bytes()).unwrap();
            String::from_utf8(request).unwrap()
        });
        (url, server)
    }

    fn head_fixture_on(host: &str) -> (url::Url, std::thread::JoinHandle<String>) {
        head_fixture_with(host, "")
    }

    fn head_fixture() -> (url::Url, std::thread::JoinHandle<String>) {
        head_fixture_on("127.0.0.1")
    }

    // Cross-site-to-top-level is not a separate input here: with no frame
    // tree the owning document stands in, and the 127.0.0.1 documents against
    // the 127.0.0.2 fixtures already classify cross-site.
    fn fetch_facts(document: &url::Url, credentials: RequestCredentials) -> WireFacts {
        WireFacts {
            class: WireClass::ScriptFetch,
            mode: RequestMode::Cors,
            credentials,
            document: Some(document.clone()),
            top_level_document: None,
            previous_url: None,
            origin_tainted: false,
            browser_started: false,
        }
    }

    fn head_lines(wire: &str) -> Vec<String> {
        wire.trim_end().lines().skip(1).map(str::to_string).collect()
    }

    #[tokio::test]
    async fn stealth_typed_dns_policy_refusals_survive_transport_wrapping() {
        struct Resolver(bool);
        impl Resolve for Resolver {
            fn resolve(&self, _: Name) -> wreq::dns::Resolving {
                let blocked = self.0;
                Box::pin(async move {
                    let error = if blocked {
                        ObscuraNetError::Blocked("test resolver denied the destination".into())
                    } else {
                        ObscuraNetError::Network("SSRF blocked: untrusted error text".into())
                    };
                    Err(error.into())
                })
            }
        }
        for blocked in [true, false] {
            let mut client = StealthHttpClient::new(Arc::new(CookieJar::new()));
            client.client = Ok(wreq::Client::builder().no_proxy()
                .dns_resolver(Arc::new(Resolver(blocked))).build().unwrap());
            let error = client.fetch(&Url::parse("http://policy.example.test/").unwrap()).await.unwrap_err();
            assert_eq!(matches!(error, ObscuraNetError::Blocked(_)), blocked, "{error}");
        }
    }

    #[tokio::test]
    async fn stealth_user_agent_override_has_consistent_wire_hints_for_navigation_and_script_fetch() {
        let agents = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
        ];
        let hints = [
            "\"Not_A Brand\";v=\"8\", \"Chromium\";v=\"120\", \"Google Chrome\";v=\"120\"",
            "\"Google Chrome\";v=\"130\", \"Not?A_Brand\";v=\"99\", \"Chromium\";v=\"130\"",
            "\"Chromium\";v=\"140\", \"Not=A?Brand\";v=\"24\", \"Google Chrome\";v=\"140\"",
        ];
        let platforms = ["\"Windows\"", "\"macOS\"", "\"Linux\""];
        for scripted in [false, true] {
            for override_mode in 0..if scripted { 3 } else { 2 } {
                let extra = override_mode > 0;
                let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let url = Url::parse(&format!("http://{}/",listener.local_addr().unwrap())).unwrap();
                let server = std::thread::spawn(move || {
                    let (mut socket,_) = listener.accept().unwrap();
                    let mut request=Vec::new();let mut bytes=[0;4096];
                    while !request.windows(4).any(|part|part==b"\r\n\r\n") {
                        let n=Read::read(&mut socket,&mut bytes).unwrap();assert!(n>0);request.extend_from_slice(&bytes[..n]);
                    }
                    Write::write_all(&mut socket,b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").unwrap();
                    String::from_utf8(request).unwrap()
                });
                let client=StealthHttpClient::with_proxy(Arc::new(CookieJar::new()),None,true).with_user_agent(Some(agents[0].into()));
                if extra {client.extra_headers.write().await.insert("user-agent".into(),agents[1].into());}
                let request_headers = if override_mode == 2 { [("User-Agent".into(), agents[2].into())].into() } else { std::collections::HashMap::new() };
                let response=if scripted {client.send_single("GET",&url,&request_headers,&[],true,true).await.unwrap()}
                    else {client.fetch(&url).await.unwrap()};
                assert_eq!(response.status,200);
                let wire=server.join().unwrap();
                for (name, expected) in [
                    ("user-agent", agents[override_mode]),
                    ("sec-ch-ua", hints[override_mode]),
                    ("sec-ch-ua-platform", platforms[override_mode]),
                ] {
                    let values = wire.lines().filter_map(|line| line.split_once(':'))
                        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                        .map(|(_, value)| value.trim()).collect::<Vec<_>>();
                    assert_eq!(values, vec![expected], "{name}: scripted={scripted}, override={override_mode}: {wire}");
                }
            }
        }
    }

    #[tokio::test]
    async fn stealth_explicit_client_hints_override_generated_values() {
        for scripted in [false, true] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                let mut bytes = [0; 4096];
                while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                    let n = Read::read(&mut socket, &mut bytes).unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&bytes[..n]);
                }
                Write::write_all(&mut socket, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").unwrap();
                String::from_utf8(request).unwrap()
            });
            let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true)
                .with_user_agent(Some("Mozilla/5.0 Chrome/120.0.0.0".into()));
            client.extra_headers.write().await.extend([
                ("sec-ch-ua".into(), "\"Custom\";v=\"1\"".into()),
                ("sec-ch-ua-platform".into(), "\"Custom OS\"".into()),
                ("sec-ch-ua-mobile".into(), "?1".into()),
            ]);
            let request_headers = if scripted { [
                ("Sec-CH-UA".into(), "\"Request\";v=\"2\"".into()),
                ("Sec-CH-UA-Platform".into(), "\"Request OS\"".into()),
                ("Sec-CH-UA-Mobile".into(), "?0".into()),
            ].into() } else { std::collections::HashMap::new() };
            let status = if scripted {
                client.send_single("GET", &url, &request_headers, &[], true, true).await.unwrap().status
            } else {
                client.fetch(&url).await.unwrap().status
            };
            assert_eq!(status, 200);
            let wire = server.join().unwrap();
            for (name, expected) in [
                ("sec-ch-ua", if scripted { "\"Request\";v=\"2\"" } else { "\"Custom\";v=\"1\"" }),
                ("sec-ch-ua-platform", if scripted { "\"Request OS\"" } else { "\"Custom OS\"" }),
                ("sec-ch-ua-mobile", if scripted { "?0" } else { "?1" }),
            ] {
                let values = wire.lines().filter_map(|line| line.split_once(':'))
                    .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value.trim()).collect::<Vec<_>>();
                assert_eq!(values, vec![expected], "{name}: scripted={scripted}: {wire}");
            }
        }
    }

    // Mirrors client::ssrf_tests::resolver_blocks_hostname_that_resolves_to_loopback.
    // Both transports must agree: a host-string check alone cannot see that a
    // public name points inward, so the stealth client needs the same resolver.
    #[tokio::test]
    async fn stealth_resolver_blocks_hostname_that_resolves_to_loopback() {
        let resolver = SsrfGuardResolver::new(false);
        let res = resolver.resolve(Name::from("localtest.me")).await;
        assert!(res.is_err(), "localtest.me -> 127.0.0.1 must be blocked");
    }

    #[tokio::test]
    async fn stealth_resolver_does_not_block_public_host() {
        // Tolerate a no-network sandbox: only an actual SSRF rejection fails.
        let resolver = SsrfGuardResolver::new(false);
        match resolver.resolve(Name::from("example.com")).await {
            Ok(_) => {}
            Err(e) => assert!(
                !e.to_string().contains("SSRF blocked"),
                "example.com wrongly SSRF-blocked: {e}"
            ),
        }
    }

    const PLAIN_BODY: &str = "<!DOCTYPE html><html><body><p id=\"mark\">gzip ok</p></body></html>";

    #[test]
    fn tracker_blocking_environment_defaults_to_enabled() {
        for value in [
            None,
            Some(""),
            Some("1"),
            Some("true"),
            Some("yes"),
            Some("on"),
            Some("invalid"),
        ] {
            assert!(
                tracker_blocking_enabled(value),
                "{value:?} must leave tracker blocking enabled"
            );
        }
        for value in [
            Some("0"), Some("false"), Some(" NO "), Some("off"), Some(" FALSE "),
        ] {
            assert!(
                !tracker_blocking_enabled(value),
                "{value:?} must disable tracker blocking"
            );
        }
    }

    // The stealth transport delegates file:// to the shared loader, so it
    // inherits the same opt-in instead of reading local files unconditionally.
    #[tokio::test]
    async fn stealth_client_reads_file_urls_only_when_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("page.html");
        std::fs::write(&path, "local-secret").unwrap();
        let url = Url::from_file_path(&path).unwrap();

        let mut client = StealthHttpClient::new(Arc::new(CookieJar::new()));
        assert!(client.fetch(&url).await.is_err());
        client.allow_file_access = true;
        assert_eq!(client.fetch(&url).await.unwrap().body, b"local-secret");
    }

    #[test]
    fn tracker_blocking_respects_host_and_setting() {
        let url = Url::parse("https://www.google-analytics.com/collect").unwrap();

        assert!(is_tracker_blocked(&url, true));
        assert!(!is_tracker_blocked(&url, false));
        assert!(!is_tracker_blocked(
            &Url::parse("https://example.com/").unwrap(), true,
        ));
        assert!(!is_tracker_blocked(
            &Url::parse("file:///tmp/page.html").unwrap(), true,
        ));
    }

    #[test]
    fn tracker_blocking_constructor_reads_environment() {
        let client = StealthHttpClient::new(Arc::new(CookieJar::new()));
        let expected = tracker_blocking_enabled(
            std::env::var("OBSCURA_BLOCK_TRACKERS").ok().as_deref(),
        );
        assert_eq!(client.block_trackers, expected);
    }

    async fn assert_tracker_blocking_request(scripted: bool) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = format!("http://{}", listener.local_addr().unwrap());
        let mut client = StealthHttpClient::with_proxy(
            Arc::new(CookieJar::new()),
            Some(&proxy),
            true,
        );
        let url = Url::parse("http://www.google-analytics.com/collect").unwrap();
        let headers = std::collections::HashMap::new();

        client.block_trackers = true;
        let blocked = if scripted {
            client.send_single("GET", &url, &headers, &[], false, false)
                .await
        } else {
            client.fetch(&url).await
        }.expect("blocked tracker returns an empty response");
        assert_eq!(blocked.status, 0);
        assert!(blocked.body.is_empty());
        assert!(tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await.is_err());

        let server = tokio::spawn(async move {
            let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
                .await.expect("request reaches local proxy").unwrap();
            let mut request = Vec::new();
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let mut buffer = [0u8; 1024];
                let count = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
                    .await.expect("request headers arrive").unwrap();
                assert_ne!(count, 0);
                request.extend_from_slice(&buffer[..count]);
            }
            assert!(String::from_utf8(request).unwrap().starts_with(
                "GET http://www.google-analytics.com/collect HTTP/1.1\r\n",
            ));
            stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await.unwrap();
        });

        client.block_trackers = false;
        let allowed = if scripted {
            client.send_single("GET", &url, &headers, &[], false, false)
                .await
        } else {
            client.fetch(&url).await
        }.expect("disabled blocking allows the request");
        assert_eq!(allowed.status, 200);
        assert_eq!(allowed.body, b"ok");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn tracker_blocking_navigation_request() {
        assert_tracker_blocking_request(false).await;
    }

    #[tokio::test]
    async fn tracker_blocking_scripted_request() {
        assert_tracker_blocking_request(true).await;
    }

    // gzip (level 9) of PLAIN_BODY, hardcoded so the fixture needs no
    // compression dependency. A wrong byte fails the assert below.
    const GZIP_BODY: &[u8] = &[
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xb3, 0x51,
        0x74, 0xf1, 0x77, 0x0e, 0x89, 0x0c, 0x70, 0x55, 0xc8, 0x28, 0xc9, 0xcd,
        0xb1, 0xb3, 0x81, 0x90, 0x49, 0xf9, 0x29, 0x95, 0x76, 0x36, 0x05, 0x0a,
        0x99, 0x29, 0xb6, 0x4a, 0xb9, 0x89, 0x45, 0xd9, 0x4a, 0x76, 0xe9, 0x55,
        0x99, 0x05, 0x0a, 0xf9, 0xd9, 0x36, 0xfa, 0x05, 0x76, 0x36, 0xfa, 0x10,
        0x69, 0x7d, 0xb0, 0x5a, 0x00, 0x80, 0x3d, 0x1c, 0x5f, 0x41, 0x00, 0x00,
        0x00,
    ];

    fn reset_fixture(respond_after_reset: bool) -> (u16, std::thread::JoinHandle<usize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let attempts = if respond_after_reset { 2 } else { 1 };
            for attempt in 0..attempts {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                    let read = stream.read(&mut buf).unwrap();
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..read]);
                }

                if attempt == 0 {
                    let socket = socket2::Socket::from(stream);
                    socket.set_linger(Some(Duration::ZERO)).unwrap();
                    drop(socket);
                } else {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                        )
                        .unwrap();
                }
            }
            attempts
        });
        (port, server)
    }

    #[tokio::test]
    async fn stealth_get_recovers_from_connection_reset() {
        let (port, server) = reset_fixture(true);
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true);
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let response = client
            .fetch(&url)
            .await
            .expect("an idempotent GET should recover from one connection reset");

        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
        assert_eq!(server.join().unwrap(), 2);
    }

    #[tokio::test]
    async fn stealth_post_does_not_retry_connection_reset() {
        let (port, server) = reset_fixture(false);
        let client = StealthHttpClient {
            client: Ok(wreq::Client::builder().no_proxy().build().unwrap()),
            no_timeout_client: Ok(wreq::Client::builder().no_proxy().build().unwrap()),
            allow_private_network: true,
            allow_file_access: false,
            block_trackers: true,
            cookie_jar: Arc::new(CookieJar::new()),
            extra_headers: tokio::sync::RwLock::new(std::collections::HashMap::new()),
            in_flight: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            platform: StealthPlatform::Windows,
            user_agent: None,
            user_agent_hints: None,
            default_headers: wreq::header::HeaderMap::new(),
        };
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let error = client
            .send_single(
                "POST",
                &url,
                &std::collections::HashMap::new(),
                b"payload",
                false,
                false,
            )
            .await
            .expect_err("POST must not be retried after a connection reset");

        assert!(matches!(error, ObscuraNetError::Network(_)));
        assert_eq!(server.join().unwrap(), 1);
    }

    // See `navigation_accepts_a_folded_response_header` in client.rs: the
    // stealth transport must read a folded header as Chrome does.
    #[tokio::test]
    async fn stealth_client_accepts_a_folded_response_header() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let response = "HTTP/1.1 200 OK\r\nContent-Security-Policy: default-src 'self'\n  https://a.example\n  https://b.example\r\ncontent-length: 6\r\nconnection: close\r\n\r\nfolded";
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true);
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();

        let resp = client
            .fetch(&url)
            .await
            .expect("a folded header must not fail the response");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.text(), "folded");
    }

    #[tokio::test]
    async fn stealth_network_error_names_the_cause() {
        // A port nobody listens on: the message must say the connection was
        // refused instead of only "error sending request", and must not be a
        // Debug dump of the error structs.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true);
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let message = client.fetch(&url).await.expect_err("nothing listens").to_string();
        assert!(message.to_lowercase().contains("refused"), "{message}");
        assert!(!message.contains("source: Some("), "{message}");
    }

    /// Serve one `Content-Encoding: gzip` response on an ephemeral port.
    async fn gzip_fixture() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        GZIP_BODY.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(GZIP_BODY).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        port
    }

    // The emulation profile advertises gzip, so origins compress. Without the
    // decoder the raw gzip bytes reach the HTML parser as document text.
    #[tokio::test]
    async fn stealth_client_decodes_gzip_response() {
        let port = gzip_fixture().await;
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true);
        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();

        let resp = client.fetch(&url).await.expect("fixture must be reachable");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.text(), PLAIN_BODY, "gzip body must be decompressed");
    }

    // #793: the opt-in must reach the DNS resolver. `validate_url` already
    // honours it for the localhost host, so a hostname target exercises the
    // resolver itself; before the fix the resolver was pinned to block and
    // refused loopback hostnames even with the flag set. Only the allowed
    // leg is asserted: CI sets OBSCURA_ALLOW_PRIVATE_NETWORK, which also
    // lifts the default block.
    #[tokio::test]
    async fn stealth_client_honors_allow_private_network_for_loopback_hostnames() {
        let port = gzip_fixture().await;
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true);
        let url = Url::parse(&format!("http://localhost:{port}/")).unwrap();

        let resp = client
            .fetch(&url)
            .await
            .expect("loopback hostname must be reachable with the opt-in");
        assert_eq!(resp.status, 200);
    }

    // A navigation the browser started (a command-line URL, CDP
    // Page.navigate, the driver's navigations): the head equals the measured
    // Chromium HTTP/1.1 navigate-top line by line.
    #[tokio::test]
    async fn browser_started_top_level_navigation_leaves_with_the_chromium_head() {
        let (url, server) = head_fixture();
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true)
            .with_user_agent(Some(UA_159.into()));
        client.fetch(&url).await.unwrap();
        let wire = server.join().unwrap();
        let expected = vec![
            format!("Host: {}", url.authority()),
            "Connection: keep-alive".to_string(),
            format!("sec-ch-ua: {SEC_CH_UA_159}"),
            "sec-ch-ua-mobile: ?0".to_string(),
            "sec-ch-ua-platform: \"Linux\"".to_string(),
            "Upgrade-Insecure-Requests: 1".to_string(),
            "User-Agent: ".to_string() + UA_159,
            "Accept: ".to_string() + DOCUMENT_ACCEPT,
            "Sec-Fetch-Site: none".to_string(),
            "Sec-Fetch-Mode: navigate".to_string(),
            "Sec-Fetch-User: ?1".to_string(),
            "Sec-Fetch-Dest: document".to_string(),
            "Accept-Encoding: gzip, deflate, br, zstd".to_string(),
            "Accept-Language: ".to_string() + LANG,
        ];
        assert_eq!(head_lines(&wire), expected, "navigate-top head: {wire}");
    }

    // A navigation the page's script started (location.href and friends,
    // which pass the initiating document): no Sec-Fetch-User, the site
    // relative to the document, the document URL as referer.
    #[tokio::test]
    async fn script_started_navigation_leaves_without_sec_fetch_user() {
        let (url, server) = head_fixture();
        let document = url::Url::parse(&format!("{}/page?k=navigate-top", url.origin().ascii_serialization())).unwrap();
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true)
            .with_user_agent(Some(UA_159.into()));
        client
            .fetch_navigation_request_from_document(&url, "GET", None, None, Some(&document), None)
            .await
            .unwrap();
        let wire = server.join().unwrap();
        let expected = vec![
            format!("Host: {}", url.authority()),
            "Connection: keep-alive".to_string(),
            format!("sec-ch-ua: {SEC_CH_UA_159}"),
            "sec-ch-ua-mobile: ?0".to_string(),
            "sec-ch-ua-platform: \"Linux\"".to_string(),
            "Upgrade-Insecure-Requests: 1".to_string(),
            "User-Agent: ".to_string() + UA_159,
            "Accept: ".to_string() + DOCUMENT_ACCEPT,
            "Sec-Fetch-Site: same-origin".to_string(),
            "Sec-Fetch-Mode: navigate".to_string(),
            "Sec-Fetch-Dest: document".to_string(),
            format!("Referer: {}/page?k=navigate-top", url.origin().ascii_serialization()),
            "Accept-Encoding: gzip, deflate, br, zstd".to_string(),
            "Accept-Language: ".to_string() + LANG,
        ];
        assert_eq!(head_lines(&wire), expected, "script-started head: {wire}");
    }

    // An iframe navigation routed the way op_fetch_url routes one: class
    // IframeNavigation, cookie last, no Sec-Fetch-User.
    #[tokio::test]
    async fn iframe_navigation_leaves_with_the_chromium_head() {
        let (url, server) = head_fixture();
        let document = url::Url::parse(&format!("{}/?k=navigate-top", url.origin().ascii_serialization())).unwrap();
        let jar = Arc::new(CookieJar::new());
        jar.set_cookie("session=1; Path=/", &url);
        let client = StealthHttpClient::with_proxy(jar, None, true)
            .with_user_agent(Some(UA_159.into()));
        let facts = WireFacts {
            class: WireClass::IframeNavigation,
            mode: RequestMode::Navigate,
            credentials: RequestCredentials::SameOrigin,
            document: Some(document.clone()),
            top_level_document: Some(document),
            previous_url: None,
            origin_tainted: false,
            browser_started: false,
        };
        let response = client
            .send_single_headers_with_context(
                "GET", &url, &std::collections::HashMap::new(), &[],
                Some(SameSiteContext::SameSite), true, 64 * 1024 * 1024, Some(&facts),
            )
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        let wire = server.join().unwrap();
        let expected = vec![
            format!("Host: {}", url.authority()),
            "Connection: keep-alive".to_string(),
            format!("sec-ch-ua: {SEC_CH_UA_159}"),
            "sec-ch-ua-mobile: ?0".to_string(),
            "sec-ch-ua-platform: \"Linux\"".to_string(),
            "Upgrade-Insecure-Requests: 1".to_string(),
            "User-Agent: ".to_string() + UA_159,
            "Accept: ".to_string() + DOCUMENT_ACCEPT,
            "Sec-Fetch-Site: same-origin".to_string(),
            "Sec-Fetch-Mode: navigate".to_string(),
            "Sec-Fetch-Dest: iframe".to_string(),
            format!("Referer: {}/?k=navigate-top", url.origin().ascii_serialization()),
            "Accept-Encoding: gzip, deflate, br, zstd".to_string(),
            "Accept-Language: ".to_string() + LANG,
            "Cookie: session=1".to_string(),
        ];
        assert_eq!(head_lines(&wire), expected, "navigate-iframe head: {wire}");
    }

    // The parser's classic script subresource through the navigation sender:
    // the measured script class, cookie last.
    #[tokio::test]
    async fn script_subresource_leaves_with_the_chromium_head() {
        let (url, server) = head_fixture();
        let initiator = url::Url::parse(&format!("{}/?k=navigate-top", url.origin().ascii_serialization())).unwrap();
        let jar = Arc::new(CookieJar::new());
        jar.set_cookie("session=1; Path=/", &url);
        let client = StealthHttpClient::with_proxy(jar, None, true)
            .with_user_agent(Some(UA_159.into()));
        let request = ResourceRequest::subresource(ResourceType::Script, &initiator);
        client
            .fetch_resource_with_callbacks(&url, request, None)
            .await
            .unwrap();
        let wire = server.join().unwrap();
        let expected = vec![
            format!("Host: {}", url.authority()),
            "Connection: keep-alive".to_string(),
            "sec-ch-ua-platform: \"Linux\"".to_string(),
            "User-Agent: ".to_string() + UA_159,
            format!("sec-ch-ua: {SEC_CH_UA_159}"),
            "sec-ch-ua-mobile: ?0".to_string(),
            "Accept: */*".to_string(),
            "Sec-Fetch-Site: same-origin".to_string(),
            "Sec-Fetch-Mode: no-cors".to_string(),
            "Sec-Fetch-Dest: script".to_string(),
            format!("Referer: {}/?k=navigate-top", url.origin().ascii_serialization()),
            "Accept-Encoding: gzip, deflate, br, zstd".to_string(),
            "Accept-Language: ".to_string() + LANG,
            "Cookie: session=1".to_string(),
        ];
        assert_eq!(head_lines(&wire), expected, "subresource-script head: {wire}");
    }

    // A cross-site no-cors subresource with credentials include carries
    // sec-fetch-storage-access: active after Sec-Fetch-Dest, and the style
    // class keeps the measured position.
    #[tokio::test]
    async fn cross_site_subresources_carry_storage_access_at_the_measured_slot() {
        for (destination, accept, dest_value) in [
            (ResourceType::Script, "*/*".to_string(), "script"),
            (ResourceType::Stylesheet, "text/css,*/*;q=0.1".to_string(), "style"),
            (ResourceType::Image, IMAGE_ACCEPT.to_string(), "image"),
        ] {
            let (url, server) = head_fixture_on("127.0.0.2");
            let initiator = url::Url::parse("http://127.0.0.1:1/?k=navigate-top").unwrap();
            let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true)
                .with_user_agent(Some(UA_159.into()));
            let request = ResourceRequest::subresource(destination, &initiator);
            client
                .fetch_resource_with_callbacks(&url, request, None)
                .await
                .unwrap();
            let wire = server.join().unwrap();
            let expected = vec![
                format!("Host: {}", url.authority()),
                "Connection: keep-alive".to_string(),
                "sec-ch-ua-platform: \"Linux\"".to_string(),
                "User-Agent: ".to_string() + UA_159,
                format!("sec-ch-ua: {SEC_CH_UA_159}"),
                "sec-ch-ua-mobile: ?0".to_string(),
                format!("Accept: {accept}"),
                "Sec-Fetch-Site: cross-site".to_string(),
                "Sec-Fetch-Mode: no-cors".to_string(),
                format!("Sec-Fetch-Dest: {dest_value}"),
                "Sec-Fetch-Storage-Access: active".to_string(),
                "Referer: http://127.0.0.1:1/".to_string(),
                "Accept-Encoding: gzip, deflate, br, zstd".to_string(),
                "Accept-Language: ".to_string() + LANG,
            ];
            assert_eq!(head_lines(&wire), expected, "subresource-{dest_value} head: {wire}");
        }
    }

    // The font class keeps origin right after host connection, before the
    // client hints.
    #[tokio::test]
    async fn font_subresource_keeps_origin_right_after_host_connection() {
        let (url, server) = head_fixture_with("127.0.0.2", "Access-Control-Allow-Origin: *\r\n");
        let initiator = url::Url::parse("http://127.0.0.1:1/?k=navigate-top").unwrap();
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true)
            .with_user_agent(Some(UA_159.into()));
        let request = ResourceRequest::subresource(ResourceType::Font, &initiator);
        client
            .fetch_resource_with_callbacks(&url, request, None)
            .await
            .unwrap();
        let wire = server.join().unwrap();
        let expected = vec![
            format!("Host: {}", url.authority()),
            "Connection: keep-alive".to_string(),
            "Origin: http://127.0.0.1:1".to_string(),
            "sec-ch-ua-platform: \"Linux\"".to_string(),
            "User-Agent: ".to_string() + UA_159,
            format!("sec-ch-ua: {SEC_CH_UA_159}"),
            "sec-ch-ua-mobile: ?0".to_string(),
            "Accept: */*".to_string(),
            "Sec-Fetch-Site: cross-site".to_string(),
            "Sec-Fetch-Mode: cors".to_string(),
            "Sec-Fetch-Dest: font".to_string(),
            "Referer: http://127.0.0.1:1/".to_string(),
            "Accept-Encoding: gzip, deflate, br, zstd".to_string(),
            "Accept-Language: ".to_string() + LANG,
        ];
        assert_eq!(head_lines(&wire), expected, "subresource-font head: {wire}");
    }

    // The content-length slot of a POST fetch: third on HTTP/1.1, right
    // after Connection.
    #[tokio::test]
    async fn post_fetch_puts_content_length_right_after_connection() {
        let (url, server) = head_fixture();
        let document = url::Url::parse(&format!("{}/page", url.origin().ascii_serialization())).unwrap();
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true)
            .with_user_agent(Some(UA_159.into()));
        let facts = fetch_facts(&document, RequestCredentials::SameOrigin);
        let response = client
            .send_single_headers_with_context(
                "POST", &url, &std::collections::HashMap::new(), b"field=1",
                Some(SameSiteContext::SameSite), true, 64 * 1024 * 1024, Some(&facts),
            )
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        let wire = server.join().unwrap();
        let lines = head_lines(&wire);
        assert_eq!(lines[0], format!("Host: {}", url.authority()), "{wire}");
        assert_eq!(lines[1], "Connection: keep-alive", "{wire}");
        assert_eq!(lines[2], "Content-Length: 7", "{wire}");
        assert_eq!(lines[3], "sec-ch-ua-platform: \"Linux\"", "{wire}");
    }

    // Cross-site fetch() from page script: the head equals the measured
    // Chromium HTTP/1.1 script-fetch line by line.
    #[tokio::test]
    async fn cross_site_script_fetch_leaves_with_the_chromium_head() {
        let (url, server) = head_fixture_on("127.0.0.2");
        let document = url::Url::parse("http://127.0.0.1:1/page?k=navigate-top").unwrap();
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true)
            .with_user_agent(Some(UA_159.into()));
        let facts = fetch_facts(&document, RequestCredentials::SameOrigin);
        let response = client
            .send_single_headers_with_context(
                "GET", &url, &std::collections::HashMap::new(), &[],
                Some(SameSiteContext::CrossSite), true, 64 * 1024 * 1024, Some(&facts),
            )
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        let wire = server.join().unwrap();
        let expected = vec![
            format!("Host: {}", url.authority()),
            "Connection: keep-alive".to_string(),
            "sec-ch-ua-platform: \"Linux\"".to_string(),
            "User-Agent: ".to_string() + UA_159,
            format!("sec-ch-ua: {SEC_CH_UA_159}"),
            "sec-ch-ua-mobile: ?0".to_string(),
            "Accept: */*".to_string(),
            "Origin: http://127.0.0.1:1".to_string(),
            "Sec-Fetch-Site: cross-site".to_string(),
            "Sec-Fetch-Mode: cors".to_string(),
            "Sec-Fetch-Dest: empty".to_string(),
            "Referer: http://127.0.0.1:1/".to_string(),
            "Accept-Encoding: gzip, deflate, br, zstd".to_string(),
            "Accept-Language: ".to_string() + LANG,
        ];
        assert_eq!(head_lines(&wire), expected, "cross-site script fetch head: {wire}");
    }

    // The credentialed cross-site fetch adds `sec-fetch-storage-access:
    // active` right after `Sec-Fetch-Dest`.
    #[tokio::test]
    async fn cross_site_credentialed_script_fetch_carries_storage_access() {
        let (url, server) = head_fixture_on("127.0.0.2");
        let document = url::Url::parse("http://127.0.0.1:1/page").unwrap();
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true)
            .with_user_agent(Some(UA_159.into()));
        let facts = fetch_facts(&document, RequestCredentials::Include);
        let response = client
            .send_single_headers_with_context(
                "GET", &url, &std::collections::HashMap::new(), &[],
                Some(SameSiteContext::CrossSite), true, 64 * 1024 * 1024, Some(&facts),
            )
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        let wire = server.join().unwrap();
        let lines = head_lines(&wire);
        let position = lines.iter()
            .position(|line| line.starts_with("Sec-Fetch-Storage-Access:"))
            .expect("storage access header missing");
        assert_eq!(lines[position], "Sec-Fetch-Storage-Access: active");
        assert_eq!(lines[position - 1], "Sec-Fetch-Dest: empty");
        assert_eq!(lines[position + 1], "Referer: http://127.0.0.1:1/");
        assert_eq!(lines.len(), 15, "storage access must add one line: {wire}");
    }

    // Same-origin fetch with a jar cookie: no Origin, the full document URL as
    // Referer, Cookie last.
    #[tokio::test]
    async fn same_origin_script_fetch_sends_the_jar_cookie_last() {
        let (url, server) = head_fixture();
        let document = url::Url::parse(&format!("{}/page?k=navigate-top#top", url.origin().ascii_serialization())).unwrap();
        let jar = Arc::new(CookieJar::new());
        jar.set_cookie(&format!("session=1; Path=/"), &url);
        let client = StealthHttpClient::with_proxy(jar, None, true)
            .with_user_agent(Some(UA_159.into()));
        let facts = fetch_facts(&document, RequestCredentials::SameOrigin);
        let response = client
            .send_single_headers_with_context(
                "GET", &url, &std::collections::HashMap::new(), &[],
                Some(SameSiteContext::SameSite), true, 64 * 1024 * 1024, Some(&facts),
            )
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        let wire = server.join().unwrap();
        let expected = vec![
            format!("Host: {}", url.authority()),
            "Connection: keep-alive".to_string(),
            "sec-ch-ua-platform: \"Linux\"".to_string(),
            "User-Agent: ".to_string() + UA_159,
            format!("sec-ch-ua: {SEC_CH_UA_159}"),
            "sec-ch-ua-mobile: ?0".to_string(),
            "Accept: */*".to_string(),
            "Sec-Fetch-Site: same-origin".to_string(),
            "Sec-Fetch-Mode: cors".to_string(),
            "Sec-Fetch-Dest: empty".to_string(),
            format!("Referer: {}/page?k=navigate-top", url.origin().ascii_serialization()),
            "Accept-Encoding: gzip, deflate, br, zstd".to_string(),
            "Accept-Language: ".to_string() + LANG,
            "Cookie: session=1".to_string(),
        ];
        assert_eq!(head_lines(&wire), expected, "same-origin script fetch head: {wire}");
    }

    // A same-origin POST carries the document origin (the Fetch rule: a
    // method that is neither GET nor HEAD sends Origin whatever its site),
    // in the slot after Accept, before Sec-Fetch-Site.
    #[tokio::test]
    async fn same_origin_post_script_fetch_carries_the_origin() {
        let (url, server) = head_fixture();
        let document = url::Url::parse(&format!("{}/page", url.origin().ascii_serialization())).unwrap();
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true)
            .with_user_agent(Some(UA_159.into()));
        let facts = fetch_facts(&document, RequestCredentials::SameOrigin);
        let response = client
            .send_single_headers_with_context(
                "POST", &url, &std::collections::HashMap::new(), &[],
                Some(SameSiteContext::SameSite), true, 64 * 1024 * 1024, Some(&facts),
            )
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        let wire = server.join().unwrap();
        let expected = vec![
            format!("Host: {}", url.authority()),
            "Connection: keep-alive".to_string(),
            "sec-ch-ua-platform: \"Linux\"".to_string(),
            "User-Agent: ".to_string() + UA_159,
            format!("sec-ch-ua: {SEC_CH_UA_159}"),
            "sec-ch-ua-mobile: ?0".to_string(),
            "Accept: */*".to_string(),
            format!("Origin: {}", url.origin().ascii_serialization()),
            "Sec-Fetch-Site: same-origin".to_string(),
            "Sec-Fetch-Mode: cors".to_string(),
            "Sec-Fetch-Dest: empty".to_string(),
            format!("Referer: {}/page", url.origin().ascii_serialization()),
            "Accept-Encoding: gzip, deflate, br, zstd".to_string(),
            "Accept-Language: ".to_string() + LANG,
        ];
        assert_eq!(head_lines(&wire), expected, "same-origin POST head: {wire}");
    }

    // A caller header keeps its own spelling and takes the measured anchor
    // slot: after sec-ch-ua-platform, before User-Agent.
    #[tokio::test]
    async fn script_fetch_keeps_the_caller_spelling_at_the_measured_anchor() {
        let (url, server) = head_fixture_on("127.0.0.2");
        let document = url::Url::parse("http://127.0.0.1:1/page").unwrap();
        let client = StealthHttpClient::with_proxy(Arc::new(CookieJar::new()), None, true)
            .with_user_agent(Some(UA_159.into()));
        let facts = fetch_facts(&document, RequestCredentials::SameOrigin);
        let headers = [("X-Requested-With".to_string(), "XMLHttpRequest".to_string())].into();
        let response = client
            .send_single_headers_with_context(
                "GET", &url, &headers, &[],
                Some(SameSiteContext::CrossSite), true, 64 * 1024 * 1024, Some(&facts),
            )
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        let wire = server.join().unwrap();
        let lines = head_lines(&wire);
        let position = lines.iter()
            .position(|line| line.starts_with("X-Requested-With:"))
            .expect("caller header missing");
        assert_eq!(lines[position], "X-Requested-With: XMLHttpRequest", "{wire}");
        assert_eq!(lines[position - 1], "sec-ch-ua-platform: \"Linux\"");
        assert_eq!(lines[position + 1], format!("User-Agent: {UA_159}"));
        assert_eq!(lines.len(), 15, "the caller header must add one line: {wire}");
    }

    // Cross-site CORS preflight from page script: the head equals the measured
    // Chromium HTTP/1.1 preflight line by line (the `preflight` class of the
    // golden). No client hints, no cookie (the jar holds one here), the two
    // access-control headers in their measured slots, `sec-fetch-mode` before
    // `sec-fetch-site`, no `priority` on HTTP/1.1.
    #[tokio::test]
    async fn cross_site_preflight_leaves_with_the_chromium_head() {
        let (url, server) = head_fixture_on("127.0.0.2");
        let document = url::Url::parse("http://127.0.0.1:1/page").unwrap();
        let jar = Arc::new(CookieJar::new());
        jar.set_cookie("session=1; Path=/", &url);
        let client = StealthHttpClient::with_proxy(jar, None, true)
            .with_user_agent(Some(UA_159.into()));
        // The page lives on a site of its own, cross-site to the peer.
        let facts = WireFacts {
            class: WireClass::Preflight,
            mode: RequestMode::Cors,
            credentials: RequestCredentials::SameOrigin,
            document: Some(document),
            top_level_document: Some(url::Url::parse("http://example.com/page").unwrap()),
            previous_url: None,
            origin_tainted: false,
            browser_started: false,
        };
        let response = client
            .send_preflight(&url, "GET", Some("x-requested-with"), &facts)
            .await
            .unwrap();
        assert_eq!(response.status, 200);
        let wire = server.join().unwrap();
        assert!(wire.starts_with("OPTIONS "), "{wire}");
        let expected = vec![
            format!("Host: {}", url.authority()),
            "Connection: keep-alive".to_string(),
            "Accept: */*".to_string(),
            "Access-Control-Request-Method: GET".to_string(),
            "Access-Control-Request-Headers: x-requested-with".to_string(),
            "Origin: http://127.0.0.1:1".to_string(),
            "User-Agent: ".to_string() + UA_159,
            "Sec-Fetch-Mode: cors".to_string(),
            "Sec-Fetch-Site: cross-site".to_string(),
            "Sec-Fetch-Dest: empty".to_string(),
            "Referer: http://127.0.0.1:1/".to_string(),
            "Accept-Encoding: gzip, deflate, br, zstd".to_string(),
            "Accept-Language: ".to_string() + LANG,
        ];
        assert_eq!(head_lines(&wire), expected, "cross-site preflight head: {wire}");
    }

    // The RFC 6455 sample pair pins the accept derivation the upgrade check
    // uses.
    #[test]
    fn websocket_accept_matches_the_rfc_sample() {
        assert_eq!(
            websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    /// One raw HTTP/1.1 listener that captures the handshake head, answers
    /// `101 Switching Protocols` with the accept of the RFC sample key (the
    /// only key the probe sends), and echoes one text frame unmasked, the
    /// way a server writes.
    fn ws_handshake_fixture() -> (url::Url, std::thread::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = url::Url::parse(&format!("ws://{}/x", listener.local_addr().unwrap())).unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut bytes = [0; 4096];
            while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                let n = Read::read(&mut socket, &mut bytes).unwrap();
                assert!(n > 0);
                request.extend_from_slice(&bytes[..n]);
            }
            Write::write_all(
                &mut socket,
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            ).unwrap();
            // The client's first frame arrives masked: read it whole so the
            // echo cannot run ahead of it, then answer one text frame.
            let mut header = [0u8; 2];
            Read::read_exact(&mut socket, &mut header).unwrap();
            let payload_len = (header[1] & 0x7f) as usize;
            let mut rest = vec![0u8; 4 + payload_len];
            Read::read_exact(&mut socket, &mut rest).unwrap();
            Write::write_all(&mut socket, b"\x81\x04pong").unwrap();
            String::from_utf8(request).unwrap()
        });
        (url, server)
    }

    // The upgrade probe: the handshake leaves through the stealth client with
    // Chromium 159's HTTP/1.1 head line by line (the golden ws-handshake, the
    // key masked, the jar cookie between accept-language and
    // sec-websocket-key), the request line stays HTTP/1.1, the upgrade
    // completes into a from_raw_socket stream and one text frame comes back.
    #[tokio::test]
    async fn websocket_handshake_leaves_with_the_chromium_head_and_upgrades() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::protocol::Role;
        use tokio_tungstenite::tungstenite::Message;

        // The RFC 6455 sample key; the fixture answers its known accept.
        const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
        let (url, server) = ws_handshake_fixture();
        // The page document is an http origin that opens a ws socket on its
        // own authority; the handshake carries that origin.
        let document =
            url::Url::parse(&format!("http://{}/page", url.authority())).unwrap();
        let jar = Arc::new(CookieJar::new());
        jar.set_cookie("session=1; Path=/", &url);
        let client = StealthHttpClient::with_proxy(jar, None, true)
            .with_user_agent(Some(UA_159.into()));

        let upgraded = client
            .websocket_handshake(&url, Some(&document), KEY)
            .await
            .expect("handshake through the stealth client must upgrade");
        let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            upgraded,
            Role::Client,
            None,
        )
        .await;
        ws.send(Message::Text("ping".into())).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .expect("echo arrives")
            .expect("echo is not an error");
        assert_eq!(reply, Message::Text("pong".into()));

        let wire = server.join().unwrap();
        assert!(wire.starts_with("GET /x HTTP/1.1\r\n"), "wire: {wire}");
        let expected = vec![
            format!("Host: {}", url.authority()),
            "Connection: Upgrade".to_string(),
            "Pragma: no-cache".to_string(),
            "Cache-Control: no-cache".to_string(),
            format!("User-Agent: {UA_159}"),
            "Upgrade: websocket".to_string(),
            format!("Origin: {}", document.origin().ascii_serialization()),
            "Sec-WebSocket-Version: 13".to_string(),
            "Accept-Encoding: gzip, deflate, br, zstd".to_string(),
            format!("Accept-Language: {LANG}"),
            "Cookie: session=1".to_string(),
            format!("Sec-WebSocket-Key: {KEY}"),
        ];
        assert_eq!(head_lines(&wire), expected, "handshake head: {wire}");
    }

}
