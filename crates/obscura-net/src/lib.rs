pub mod client;
mod document_progress;
pub use document_progress::{DocumentInterruption, DocumentProgress, DocumentRequest, DocumentResponse, InterruptedDocument};
pub mod cookies;
pub mod encoding;
pub mod interceptor;
pub mod robots;
pub mod blocklist;
pub mod stealth_platform;
pub mod wire_profile;
#[cfg(feature = "stealth")]
pub mod disk_sink;
#[cfg(feature = "stealth")]
pub mod wire_writer;
#[cfg(feature = "stealth")]
pub mod wreq_client;

pub use client::{
    env_allows_private_network, fetch_max_body_bytes_override, is_forbidden_ip,
    redirect_taints_origin, reqwest_proxy,
    validate_proxy_url, CallbackRegistry, ObscuraHttpClient, ObscuraNetError, RequestCallback,
    RequestCredentials, RequestInfo, RequestMode, ResourceRequest, ResourceType, Response,
    ResponseCallback, SsrfGuardResolver,
};
pub use cookies::{
    canonical_domain, default_cookie_path, same_site, CookieInfo, CookieJar, SameSiteContext,
};
pub use encoding::{
    decode_non_html, decode_response, decode_response_with_name, decode_with_label, label_name,
    url_encode_query,
};
pub use robots::RobotsCache;
pub use blocklist::is_blocked as is_tracker_blocked;
pub use stealth_platform::StealthPlatform;
pub use wire_profile::{
    cross_site_to_top_level, h1_header_name, wire_class_of, wire_profile, WireClass,
    WireDestination, WireProfile, WireRequest,
};
#[cfg(feature = "stealth")]
pub use disk_sink::{
    resolve_sink_path, run_sink_job, CancelReceiver, SinkJobSpec, SinkOutcome, SinkPathError,
    SinkStatus,
};
#[cfg(feature = "stealth")]
pub use wreq_client::{
    StealthHttpClient, WireFacts, STEALTH_NAVIGATOR_PLATFORM, STEALTH_UA_PLATFORM,
    STEALTH_UA_PLATFORM_VERSION, STEALTH_USER_AGENT,
};

mod operator_hint;
pub use operator_hint::private_network_error_hint;
