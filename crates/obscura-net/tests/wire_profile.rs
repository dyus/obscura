//! The wire profile table against the measured Chromium 159 reference
//! (Chromium 159.0.8154.58, local loopback stand; order is what the server
//! saw). Pure data: URLs are parsed, nothing is sent. The wire itself is
//! checked by the signature stand scenarios.

use std::borrow::Cow;

use obscura_net::wire_profile::{
    h1_header_name, wire_profile, WireClass, WireDestination, WireProfile, WireRequest,
};
use obscura_net::{RequestCredentials, RequestMode};
use url::Url;

const UA_159: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.8154.58 Safari/537.36";
const UA_145: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36";
const LANG: &str = "en-US,en;q=0.9";
const DOCUMENT_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7";
const IMAGE_ACCEPT: &str =
    "image/jxl,image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8";
const SEC_CH_UA_159: &str = "\"Chromium\";v=\"159\", \"Not/A)Brand\";v=\"8\"";
const SEC_CH_UA_145_FORMULA: &str =
    "\"Not:A-Brand\";v=\"99\", \"Google Chrome\";v=\"145\", \"Chromium\";v=\"145\"";

fn profile<'a>(
    class: WireClass,
    mode: RequestMode,
    credentials: RequestCredentials,
    url: &'a Url,
    document: Option<&'a Url>,
    method: &'a str,
    previous_url: Option<&'a Url>,
    origin_tainted: bool,
    user_agent: &'a str,
    accept_language: &'a str,
    has_cookie: bool,
    cross_site_to_top_level_site: bool,
    caller: &'a [&'a str],
) -> WireProfile<'a> {
    wire_profile(&WireRequest {
        class,
        mode,
        credentials,
        url,
        document,
        method,
        // The tests below describe a browser-started navigation unless a
        // test states otherwise: the driver's navigations are the ones the
        // stand compares.
        browser_started: class == WireClass::TopLevelNavigation,
        has_body: false,
        previous_url,
        origin_tainted,
        user_agent,
        accept_language,
        has_cookie,
        cross_site_to_top_level_site,
        caller_headers: caller,
    })
}

fn fetch<'a>(
    credentials: RequestCredentials,
    url: &'a Url,
    document: Option<&'a Url>,
    method: &'a str,
    previous_url: Option<&'a Url>,
    origin_tainted: bool,
    has_cookie: bool,
    cross_site_to_top_level_site: bool,
    accept_language: &'a str,
    caller: &'a [&'a str],
) -> WireProfile<'a> {
    profile(
        WireClass::ScriptFetch,
        RequestMode::Cors,
        credentials,
        url,
        document,
        method,
        previous_url,
        origin_tainted,
        UA_159,
        accept_language,
        has_cookie,
        cross_site_to_top_level_site,
        caller,
    )
}

fn has(order: &[Cow<'_, str>], name: &str) -> bool {
    order.iter().any(|entry| entry == name)
}

fn has_ci(order: &[Cow<'_, str>], name: &str) -> bool {
    order.iter().any(|entry| entry.eq_ignore_ascii_case(name))
}

const CHATURBATE: &str = "https://chaturbate.com/";

#[test]
fn cross_site_fetch_matches_the_measured_http2_order() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "https://media.example-cdn.com/playlist.m3u8"
        .parse()
        .unwrap();
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        false,
        false,
        LANG,
        &[],
    );
    assert_eq!(
        p.order,
        vec![
            "sec-ch-ua-platform",
            "user-agent",
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "accept",
            "origin",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "referer",
            "accept-encoding",
            "accept-language",
            "priority",
        ]
    );
    assert_eq!(p.value("sec-ch-ua"), Some(SEC_CH_UA_159));
    assert_eq!(p.value("sec-ch-ua-mobile"), Some("?0"));
    assert_eq!(p.value("sec-ch-ua-platform"), Some("\"Linux\""));
    assert!(p.client_hints_measured);
    assert_eq!(p.value("user-agent"), Some(UA_159));
    assert_eq!(p.value("accept"), Some("*/*"));
    assert_eq!(p.value("sec-fetch-site"), Some("cross-site"));
    assert_eq!(p.value("sec-fetch-mode"), Some("cors"));
    assert_eq!(p.value("sec-fetch-dest"), Some("empty"));
    // strict-origin-when-cross-origin: the origin with a trailing slash.
    assert_eq!(p.value("referer"), Some("https://chaturbate.com/"));
    assert_eq!(p.value("origin"), Some("https://chaturbate.com"));
    assert_eq!(p.value("priority"), Some("u=1, i"));
    assert_eq!(p.value("accept-encoding"), Some("gzip, deflate, br, zstd"));
    assert_eq!(p.value("accept-language"), Some("en-US,en;q=0.9"));
}

#[test]
fn same_origin_fetch_referer_is_the_full_document_url_without_a_fragment() {
    let document: Url = "https://chaturbate.com/accounts/login#top".parse().unwrap();
    let target: Url = "https://chaturbate.com/api/user".parse().unwrap();
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        true,
        false,
        LANG,
        &[],
    );
    assert!(!has(&p.order, "origin"));
    assert_eq!(p.value("origin"), None);
    assert_eq!(
        p.value("referer"),
        Some("https://chaturbate.com/accounts/login")
    );
    assert_eq!(p.value("sec-fetch-site"), Some("same-origin"));
    assert_eq!(p.value("sec-fetch-storage-access"), None);
    // The cookie is the page jar's value, so the profile owns only the slot.
    assert_eq!(
        &p.order[p.order.len() - 4..],
        ["accept-encoding", "accept-language", "cookie", "priority"]
    );
    assert_eq!(p.value("cookie"), None);
}

#[test]
fn same_site_on_the_public_suffix_list_and_across_ports() {
    // The stand measured localhost on two ports as same-site.
    let document: Url = "http://localhost:8081/".parse().unwrap();
    let target: Url = "http://localhost:8080/api".parse().unwrap();
    let p = fetch(
        RequestCredentials::Include,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        true,
        false,
        LANG,
        &[],
    );
    assert_eq!(p.value("sec-fetch-site"), Some("same-site"));
    assert_eq!(p.value("origin"), Some("http://localhost:8081"));
    assert!(!has(&p.order, "sec-fetch-storage-access"));

    // One registrable domain per the public suffix list, different origin.
    let document: Url = "https://a.example.com/".parse().unwrap();
    let target: Url = "https://b.example.com/api".parse().unwrap();
    let p = fetch(
        RequestCredentials::Include,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        true,
        false,
        LANG,
        &[],
    );
    assert_eq!(p.value("sec-fetch-site"), Some("same-site"));
    assert!(!has(&p.order, "sec-fetch-storage-access"));
}

#[test]
fn https_document_to_http_target_suppresses_the_referer() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "http://insecure.example.com/track".parse().unwrap();
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        false,
        false,
        LANG,
        &[],
    );
    assert!(!has(&p.order, "referer"));
    assert_eq!(p.value("referer"), None);
    assert_eq!(p.value("sec-fetch-site"), Some("cross-site"));
}

#[test]
fn first_top_level_navigation_sends_none_site_and_the_measured_order() {
    let target: Url = CHATURBATE.parse().unwrap();
    let p = profile(
        WireClass::TopLevelNavigation,
        RequestMode::Navigate,
        RequestCredentials::Include,
        &target,
        None,
        "GET",
        None,
        false,
        UA_159,
        LANG,
        false,
        false,
        &[],
    );
    assert_eq!(
        p.order,
        vec![
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "upgrade-insecure-requests",
            "user-agent",
            "accept",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-user",
            "sec-fetch-dest",
            "accept-encoding",
            "accept-language",
            "priority",
        ]
    );
    assert_eq!(p.value("sec-fetch-site"), Some("none"));
    assert_eq!(p.value("sec-fetch-user"), Some("?1"));
    assert_eq!(p.value("upgrade-insecure-requests"), Some("1"));
    assert_eq!(p.value("sec-fetch-mode"), Some("navigate"));
    assert_eq!(p.value("sec-fetch-dest"), Some("document"));
    assert_eq!(p.value("accept"), Some(DOCUMENT_ACCEPT));
    assert_eq!(p.value("priority"), Some("u=0, i"));
    assert_eq!(p.value("referer"), None);
    // The top-level navigation never carries the storage-access header.
    assert!(!has(&p.order, "sec-fetch-storage-access"));
}

#[test]
fn iframe_navigation_has_no_sec_fetch_user_and_the_cookie_slot_last() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "https://chaturbate.com/embed/room".parse().unwrap();
    let p = profile(
        WireClass::IframeNavigation,
        RequestMode::Navigate,
        RequestCredentials::Include,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        UA_159,
        LANG,
        true,
        false,
        &[],
    );
    assert_eq!(
        p.order,
        vec![
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "upgrade-insecure-requests",
            "user-agent",
            "accept",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "referer",
            "accept-encoding",
            "accept-language",
            "cookie",
            "priority",
        ]
    );
    assert!(!has(&p.order, "sec-fetch-user"));
    assert_eq!(p.value("upgrade-insecure-requests"), Some("1"));
    assert_eq!(p.value("sec-fetch-dest"), Some("iframe"));
    assert_eq!(p.value("sec-fetch-site"), Some("same-origin"));
    assert_eq!(p.value("priority"), Some("u=0, i"));

    // Cross-origin iframe: site goes cross-site, the referer becomes the origin.
    let target: Url = "https://other.example.com/embed".parse().unwrap();
    let p = profile(
        WireClass::IframeNavigation,
        RequestMode::Navigate,
        RequestCredentials::Include,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        UA_159,
        LANG,
        false,
        false,
        &[],
    );
    assert_eq!(p.value("sec-fetch-site"), Some("cross-site"));
    assert_eq!(p.value("referer"), Some("https://chaturbate.com/"));
}

#[test]
fn preflight_has_no_client_hints_and_no_cookie() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "https://media.example-cdn.com/upload".parse().unwrap();
    let caller = [
        "access-control-request-method",
        "access-control-request-headers",
    ];
    // Include credentials and cross-site to the top-level site: the preflight
    // still never carries the storage-access header.
    let p = profile(
        WireClass::Preflight,
        RequestMode::Cors,
        RequestCredentials::Include,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        UA_159,
        LANG,
        true,
        true,
        &caller,
    );
    assert_eq!(
        p.order,
        vec![
            "accept",
            "access-control-request-method",
            "access-control-request-headers",
            "origin",
            "user-agent",
            "sec-fetch-mode",
            "sec-fetch-site",
            "sec-fetch-dest",
            "referer",
            "accept-encoding",
            "accept-language",
            "priority",
        ]
    );
    // The measured HTTP/1.1 preflight head, Host and Connection first.
    assert_eq!(
        p.order_h1,
        vec![
            "Host",
            "Connection",
            "Accept",
            "Access-Control-Request-Method",
            "Access-Control-Request-Headers",
            "Origin",
            "User-Agent",
            "Sec-Fetch-Mode",
            "Sec-Fetch-Site",
            "Sec-Fetch-Dest",
            "Referer",
            "Accept-Encoding",
            "Accept-Language",
        ]
    );
    for hint in ["sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"] {
        assert!(!has(&p.order, hint), "{hint}");
        assert_eq!(p.value(hint), None);
    }
    assert!(!has(&p.order, "cookie"));
    assert!(!has(&p.order, "sec-fetch-storage-access"));
    assert_eq!(p.value("cookie"), None);
    assert_eq!(p.value("accept"), Some("*/*"));
    assert_eq!(p.value("sec-fetch-mode"), Some("cors"));
    assert_eq!(p.value("sec-fetch-site"), Some("cross-site"));
    assert_eq!(p.value("sec-fetch-dest"), Some("empty"));
    assert_eq!(p.value("origin"), Some("https://chaturbate.com"));
    assert_eq!(p.value("priority"), Some("u=1, i"));
    // The access-control values come from the caller, not from the profile.
    assert_eq!(p.value("access-control-request-method"), None);
}

#[test]
fn an_unmeasured_ua_major_falls_back_to_the_upstream_formula() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "https://media.example-cdn.com/x".parse().unwrap();
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        false,
        false,
        LANG,
        &[],
    );
    assert!(p.client_hints_measured);
    assert_eq!(p.value("sec-ch-ua"), Some(SEC_CH_UA_159));

    let p = profile(
        WireClass::ScriptFetch,
        RequestMode::Cors,
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        UA_145,
        LANG,
        false,
        false,
        &[],
    );
    assert!(!p.client_hints_measured);
    assert_eq!(p.value("sec-ch-ua"), Some(SEC_CH_UA_145_FORMULA));
    assert_eq!(p.value("sec-ch-ua-platform"), Some("\"Linux\""));
    assert_eq!(p.value("sec-ch-ua-mobile"), Some("?0"));
}

#[test]
fn order_h1_is_the_http2_order_without_priority_plus_host_and_connection() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "https://media.example-cdn.com/asset".parse().unwrap();
    let cases = [
        (WireClass::TopLevelNavigation, RequestMode::Navigate),
        (WireClass::IframeNavigation, RequestMode::Navigate),
        (WireClass::ScriptFetch, RequestMode::Cors),
        (
            WireClass::Subresource(WireDestination::Script),
            RequestMode::NoCors,
        ),
        (
            WireClass::Subresource(WireDestination::Style),
            RequestMode::NoCors,
        ),
        (
            WireClass::Subresource(WireDestination::Image),
            RequestMode::NoCors,
        ),
        (
            WireClass::Subresource(WireDestination::Font),
            RequestMode::Cors,
        ),
        (WireClass::Preflight, RequestMode::Cors),
    ];
    for (class, mode) in cases {
        let p = profile(
            class,
            mode,
            RequestCredentials::SameOrigin,
            &target,
            Some(&document),
            "GET",
            None,
            false,
            UA_159,
            LANG,
            true,
            false,
            &[],
        );
        assert!(!has_ci(&p.order_h1, "priority"), "{class:?}");
        assert_eq!(&p.order_h1[..2], ["Host", "Connection"], "{class:?}");
        let expected: Vec<Cow<'_, str>> = ["Host", "Connection"]
            .into_iter()
            .map(Cow::Borrowed)
            .chain(
                p.order
                    .iter()
                    .filter(|name| name.as_ref() != "priority")
                    .map(|name| h1_header_name(name.as_ref())),
            )
            .collect();
        assert_eq!(p.order_h1, expected, "{class:?}");
        // host and connection are the profile's own values.
        assert_eq!(p.value("host"), Some("media.example-cdn.com"), "{class:?}");
        assert_eq!(p.value("connection"), Some("keep-alive"), "{class:?}");
    }

    // The handshake has one table: order_h1 is the cased form of order.
    let handshake: Url = "wss://ws.example-cdn.com/socket".parse().unwrap();
    let p = profile(
        WireClass::WebSocketHandshake,
        RequestMode::Navigate,
        RequestCredentials::Include,
        &handshake,
        Some(&document),
        "GET",
        None,
        false,
        UA_159,
        LANG,
        true,
        false,
        &[],
    );
    let expected: Vec<Cow<'_, str>> = p
        .order
        .iter()
        .map(|name| h1_header_name(name.as_ref()))
        .collect();
    assert_eq!(p.order_h1, expected);
}

#[test]
fn http1_fetch_head_matches_the_measured_signature() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "https://media.example-cdn.com/playlist.m3u8"
        .parse()
        .unwrap();
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        true,
        false,
        LANG,
        &[],
    );
    // The measured HTTP/1.1 fetch head, letter case as captured.
    assert_eq!(
        p.order_h1,
        vec![
            "Host",
            "Connection",
            "sec-ch-ua-platform",
            "User-Agent",
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "Accept",
            "Origin",
            "Sec-Fetch-Site",
            "Sec-Fetch-Mode",
            "Sec-Fetch-Dest",
            "Referer",
            "Accept-Encoding",
            "Accept-Language",
            "Cookie",
        ]
    );
    // The same request's HTTP/2 view carries priority and no host/connection.
    assert_eq!(
        p.order,
        vec![
            "sec-ch-ua-platform",
            "user-agent",
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "accept",
            "origin",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "referer",
            "accept-encoding",
            "accept-language",
            "cookie",
            "priority",
        ]
    );
    // The values cover both views.
    assert_eq!(p.value("host"), Some("media.example-cdn.com"));
    assert_eq!(p.value("connection"), Some("keep-alive"));
    assert_eq!(p.value("priority"), Some("u=1, i"));
}

#[test]
fn http1_host_is_the_url_authority_and_caller_names_are_ignored() {
    let document: Url = CHATURBATE.parse().unwrap();
    // Passing host and connection as caller headers must not drop or move
    // the profile's own values.
    let caller = ["host", "connection"];
    for (url, host) in [
        (
            "https://media.example-cdn.com/asset",
            "media.example-cdn.com",
        ),
        ("http://127.0.0.1:8080/asset", "127.0.0.1:8080"),
        (
            "https://media.example-cdn.com:443/asset",
            "media.example-cdn.com",
        ),
        ("http://[::1]:8080/asset", "[::1]:8080"),
    ] {
        let target: Url = url.parse().unwrap();
        let p = fetch(
            RequestCredentials::SameOrigin,
            &target,
            Some(&document),
            "GET",
            None,
            false,
            false,
            false,
            LANG,
            &caller,
        );
        assert_eq!(
            p.order_h1.first().map(|name| name.as_ref()),
            Some("Host"),
            "{url}"
        );
        assert_eq!(p.value("host"), Some(host), "{url}");
        assert_eq!(p.value("connection"), Some("keep-alive"), "{url}");
        assert!(!has_ci(&p.order_h1[2..], "host"), "{url}");
    }
}

#[test]
fn cross_site_credentialed_requests_carry_sec_fetch_storage_access_after_dest() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "https://media.example-cdn.com/x".parse().unwrap();

    // fetch and XHR share the ScriptFetch class.
    let p = fetch(
        RequestCredentials::Include,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        false,
        true,
        LANG,
        &[],
    );
    let pos = p
        .order
        .iter()
        .position(|name| name.as_ref() == "sec-fetch-storage-access")
        .unwrap();
    assert_eq!(p.order[pos - 1].as_ref(), "sec-fetch-dest");
    assert_eq!(p.order[pos + 1].as_ref(), "referer");
    assert_eq!(p.value("sec-fetch-storage-access"), Some("active"));

    // The no-cors subresources <img>, <script> and <link rel=stylesheet>,
    // whose credentials are include by default.
    for dest in [
        WireDestination::Image,
        WireDestination::Script,
        WireDestination::Style,
    ] {
        let p = profile(
            WireClass::Subresource(dest),
            RequestMode::NoCors,
            RequestCredentials::Include,
            &target,
            Some(&document),
            "GET",
            None,
            false,
            UA_159,
            LANG,
            true,
            true,
            &[],
        );
        let pos = p
            .order
            .iter()
            .position(|name| name.as_ref() == "sec-fetch-storage-access")
            .unwrap();
        assert_eq!(p.order[pos - 1].as_ref(), "sec-fetch-dest", "{dest:?}");
        assert_eq!(p.value("sec-fetch-storage-access"), Some("active"));
        assert!(has(&p.order, "cookie"), "{dest:?} sends cookies");
    }

    // An iframe navigation to such a URL carries the header too.
    let p = profile(
        WireClass::IframeNavigation,
        RequestMode::Navigate,
        RequestCredentials::Include,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        UA_159,
        LANG,
        true,
        true,
        &[],
    );
    let pos = p
        .order
        .iter()
        .position(|name| name.as_ref() == "sec-fetch-storage-access")
        .unwrap();
    assert_eq!(p.order[pos - 1].as_ref(), "sec-fetch-dest");
    assert_eq!(p.order[pos + 1].as_ref(), "referer");
    assert_eq!(p.value("sec-fetch-storage-access"), Some("active"));
}

#[test]
fn sec_fetch_storage_access_is_absent_without_cross_site_credentials() {
    let document: Url = CHATURBATE.parse().unwrap();
    let same_origin: Url = "https://chaturbate.com/api".parse().unwrap();
    let same_site: Url = "http://localhost:8080/api".parse().unwrap();
    let same_site_document: Url = "http://localhost:8081/".parse().unwrap();
    let cross_site: Url = "https://media.example-cdn.com/x".parse().unwrap();

    // Same-origin with include.
    let p = fetch(
        RequestCredentials::Include,
        &same_origin,
        Some(&document),
        "GET",
        None,
        false,
        true,
        false,
        LANG,
        &[],
    );
    assert!(!has(&p.order, "sec-fetch-storage-access"));

    // Same-site to the initiator with the same credentials.
    let p = fetch(
        RequestCredentials::Include,
        &same_site,
        Some(&same_site_document),
        "GET",
        None,
        false,
        true,
        false,
        LANG,
        &[],
    );
    assert_eq!(p.value("sec-fetch-site"), Some("same-site"));
    assert!(!has(&p.order, "sec-fetch-storage-access"));

    // Cross-site with omit.
    let p = fetch(
        RequestCredentials::Omit,
        &cross_site,
        Some(&document),
        "GET",
        None,
        false,
        false,
        true,
        LANG,
        &[],
    );
    assert!(!has(&p.order, "sec-fetch-storage-access"));
}

#[test]
fn same_site_to_the_initiator_but_cross_site_to_the_top_level_site_carries_it() {
    // Measured on the stand: a credentialed fetch from an iframe on one
    // localhost port under a top-level page on 127.0.0.1 to another
    // localhost port carries sec-fetch-site: same-site together with
    // sec-fetch-storage-access: active. The site relation is computed
    // against the initiator, the storage-access header against the
    // top-level site.
    let document: Url = "http://localhost:8081/".parse().unwrap();
    let target: Url = "http://localhost:8080/api".parse().unwrap();
    let p = fetch(
        RequestCredentials::Include,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        true,
        true,
        LANG,
        &[],
    );
    assert_eq!(p.value("sec-fetch-site"), Some("same-site"));
    let pos = p
        .order
        .iter()
        .position(|name| name.as_ref() == "sec-fetch-storage-access")
        .unwrap();
    assert_eq!(p.order[pos - 1].as_ref(), "sec-fetch-dest");
    assert_eq!(p.order[pos + 1].as_ref(), "referer");
    assert_eq!(p.value("sec-fetch-storage-access"), Some("active"));
}

#[test]
fn every_class_supplies_what_the_disabled_client_defaults_would_have_sent() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "https://media.example-cdn.com/x".parse().unwrap();
    let cases = [
        (WireClass::TopLevelNavigation, RequestMode::Navigate),
        (WireClass::IframeNavigation, RequestMode::Navigate),
        (WireClass::ScriptFetch, RequestMode::Cors),
        (
            WireClass::Subresource(WireDestination::Script),
            RequestMode::NoCors,
        ),
        (
            WireClass::Subresource(WireDestination::Style),
            RequestMode::NoCors,
        ),
        (
            WireClass::Subresource(WireDestination::Image),
            RequestMode::NoCors,
        ),
        (
            WireClass::Subresource(WireDestination::Font),
            RequestMode::Cors,
        ),
        (WireClass::Preflight, RequestMode::Cors),
    ];
    for (class, mode) in cases {
        let p = profile(
            class,
            mode,
            RequestCredentials::SameOrigin,
            &target,
            Some(&document),
            "GET",
            None,
            false,
            UA_159,
            LANG,
            false,
            false,
            &[],
        );
        for name in ["user-agent", "accept-encoding", "accept-language"] {
            let h1_name = h1_header_name(name);
            assert!(has(&p.order, name), "{class:?} missing {name}");
            assert!(
                p.value(name).is_some(),
                "{class:?} missing value for {name}"
            );
            assert!(
                has(&p.order_h1, h1_name.as_ref()),
                "{class:?} h1 missing {name}"
            );
        }
        let hints_expected = !matches!(class, WireClass::Preflight);
        for name in ["sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"] {
            let h1_name = h1_header_name(name);
            assert_eq!(has(&p.order, name), hints_expected, "{class:?} hint {name}");
            assert_eq!(
                has(&p.order_h1, h1_name.as_ref()),
                hints_expected,
                "{class:?} h1 hint {name}"
            );
        }
    }
    // The handshake is always an HTTP/1.1 Upgrade and carries the identity
    // headers but no client hints.
    let handshake: Url = "wss://ws.example-cdn.com/socket".parse().unwrap();
    let p = profile(
        WireClass::WebSocketHandshake,
        RequestMode::Navigate,
        RequestCredentials::Include,
        &handshake,
        Some(&document),
        "GET",
        None,
        false,
        UA_159,
        LANG,
        false,
        false,
        &[],
    );
    for name in ["user-agent", "accept-encoding", "accept-language"] {
        assert!(has(&p.order, name), "handshake missing {name}");
        assert!(
            has(&p.order_h1, h1_header_name(name).as_ref()),
            "handshake h1 missing {name}"
        );
    }
    for name in ["sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"] {
        assert!(!has(&p.order, name), "handshake should not send {name}");
        assert!(
            !has(&p.order_h1, h1_header_name(name).as_ref()),
            "handshake h1 should not send {name}"
        );
    }
}

#[test]
fn font_carries_origin_first_even_same_origin() {
    let document: Url = CHATURBATE.parse().unwrap();
    let cross: Url = "https://fonts.example-cdn.com/room.woff2".parse().unwrap();
    let p = profile(
        WireClass::Subresource(WireDestination::Font),
        RequestMode::Cors,
        RequestCredentials::SameOrigin,
        &cross,
        Some(&document),
        "GET",
        None,
        false,
        UA_159,
        LANG,
        false,
        false,
        &[],
    );
    assert_eq!(p.order.first().map(|name| name.as_ref()), Some("origin"));
    assert_eq!(
        p.order,
        vec![
            "origin",
            "sec-ch-ua-platform",
            "user-agent",
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "accept",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "referer",
            "accept-encoding",
            "accept-language",
            "priority",
        ]
    );
    assert_eq!(p.value("sec-fetch-mode"), Some("cors"));
    assert_eq!(p.value("sec-fetch-dest"), Some("font"));
    assert_eq!(p.value("origin"), Some("https://chaturbate.com"));
    assert_eq!(p.value("accept"), Some("*/*"));
    assert_eq!(p.value("priority"), Some("u=0"));
    assert!(!has(&p.order, "sec-fetch-storage-access"));

    // Same-origin font: origin still comes first.
    let same: Url = "https://chaturbate.com/fonts/room.woff2".parse().unwrap();
    let p = profile(
        WireClass::Subresource(WireDestination::Font),
        RequestMode::Cors,
        RequestCredentials::SameOrigin,
        &same,
        Some(&document),
        "GET",
        None,
        false,
        UA_159,
        LANG,
        false,
        false,
        &[],
    );
    assert_eq!(p.order.first().map(|name| name.as_ref()), Some("origin"));
    assert_eq!(p.value("sec-fetch-site"), Some("same-origin"));
}

#[test]
fn http1_font_keeps_origin_right_after_host_connection() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "https://fonts.example-cdn.com/room.woff2".parse().unwrap();
    let p = profile(
        WireClass::Subresource(WireDestination::Font),
        RequestMode::Cors,
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        UA_159,
        LANG,
        false,
        false,
        &[],
    );
    assert_eq!(&p.order_h1[..3], ["Host", "Connection", "Origin"]);
    assert!(!has_ci(&p.order_h1, "priority"));
}

#[test]
fn websocket_handshake_is_the_measured_http1_upgrade_order() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "wss://ws.example-cdn.com/socket".parse().unwrap();
    let caller = ["origin", "sec-websocket-key"];
    let p = profile(
        WireClass::WebSocketHandshake,
        RequestMode::Navigate,
        RequestCredentials::Include,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        UA_159,
        LANG,
        true,
        false,
        &caller,
    );
    assert_eq!(
        p.order,
        vec![
            "host",
            "connection",
            "pragma",
            "cache-control",
            "user-agent",
            "upgrade",
            "origin",
            "sec-websocket-version",
            "accept-encoding",
            "accept-language",
            "cookie",
            "sec-websocket-key",
        ]
    );
    // The cased form is measured too.
    assert_eq!(
        p.order_h1,
        vec![
            "Host",
            "Connection",
            "Pragma",
            "Cache-Control",
            "User-Agent",
            "Upgrade",
            "Origin",
            "Sec-WebSocket-Version",
            "Accept-Encoding",
            "Accept-Language",
            "Cookie",
            "Sec-WebSocket-Key",
        ]
    );
    // host and connection are the profile's own values here too.
    assert_eq!(p.value("host"), Some("ws.example-cdn.com"));
    assert_eq!(p.value("connection"), Some("Upgrade"));
    assert_eq!(p.value("upgrade"), Some("websocket"));
    assert_eq!(p.value("sec-websocket-version"), Some("13"));
    assert_eq!(p.value("pragma"), Some("no-cache"));
    assert_eq!(p.value("cache-control"), Some("no-cache"));
    assert_eq!(p.value("user-agent"), Some(UA_159));
    assert_eq!(p.value("priority"), None);
    // The remaining handshake fields and the cookie are the sender's values.
    for name in ["origin", "sec-websocket-key", "cookie"] {
        assert_eq!(p.value(name), None, "{name}");
    }
    for name in [
        "accept",
        "referer",
        "priority",
        "sec-fetch-site",
        "sec-fetch-storage-access",
        "sec-websocket-extensions",
    ] {
        assert!(!has(&p.order, name), "{name}");
        assert!(!has_ci(&p.order_h1, name), "{name}");
    }
}

#[test]
fn a_caller_header_sits_where_the_measured_rows_place_it() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "https://media.example-cdn.com/x".parse().unwrap();

    // Measured HTTP/2 capture of 2026-12-17: sec-ch-ua-platform
    // x-requested-with user-agent sec-ch-ua sec-ch-ua-mobile accept ...
    let caller = ["x-requested-with"];
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        false,
        false,
        LANG,
        &caller,
    );
    let pos = p
        .order
        .iter()
        .position(|name| name.as_ref() == "x-requested-with")
        .unwrap();
    assert_eq!(p.order[pos - 1].as_ref(), "sec-ch-ua-platform");
    assert_eq!(p.order[pos + 1].as_ref(), "user-agent");
    assert_eq!(p.value("x-requested-with"), None);

    // The same slot on HTTP/1.1, the caller's spelling kept.
    let pos = p
        .order_h1
        .iter()
        .position(|name| name.as_ref() == "x-requested-with")
        .unwrap();
    assert_eq!(p.order_h1[pos - 1].as_ref(), "sec-ch-ua-platform");
    assert_eq!(p.order_h1[pos + 1].as_ref(), "User-Agent");
}

#[test]
fn a_mixed_case_caller_name_is_lowercased_on_http2_and_kept_on_http1() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "https://media.example-cdn.com/x".parse().unwrap();
    let caller = ["X-Requested-With"];
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        false,
        false,
        LANG,
        &caller,
    );
    // HTTP/2 lowercases every name on the wire.
    assert!(has(&p.order, "x-requested-with"));
    assert!(!has(&p.order, "X-Requested-With"));
    // HTTP/1.1 keeps the spelling the caller used.
    assert!(has(&p.order_h1, "X-Requested-With"));
    assert!(!has(&p.order_h1, "x-requested-with"));
    // The slot is the same as for the lowercase spelling.
    let pos = p
        .order_h1
        .iter()
        .position(|name| name.as_ref() == "X-Requested-With")
        .unwrap();
    assert_eq!(p.order_h1[pos - 1].as_ref(), "sec-ch-ua-platform");
    assert_eq!(p.order_h1[pos + 1].as_ref(), "User-Agent");
}

#[test]
fn a_caller_supplied_accept_keeps_its_slot_and_drops_the_profile_value() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "https://media.example-cdn.com/x".parse().unwrap();
    let caller = ["accept"];
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        false,
        false,
        LANG,
        &caller,
    );
    let pos = p
        .order
        .iter()
        .position(|name| name.as_ref() == "accept")
        .unwrap();
    assert_eq!(p.order[pos + 1].as_ref(), "origin");
    assert_eq!(p.value("accept"), None);
}

#[test]
fn accept_language_is_the_configured_input_not_a_constant() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "https://media.example-cdn.com/x".parse().unwrap();
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        None,
        false,
        false,
        false,
        "de-DE,de;q=0.9",
        &[],
    );
    assert_eq!(p.value("accept-language"), Some("de-DE,de;q=0.9"));
    let pos = p
        .order
        .iter()
        .position(|name| name.as_ref() == "accept-language")
        .unwrap();
    assert_eq!(p.order[pos - 1].as_ref(), "accept-encoding");
}

#[test]
fn subresource_accept_dest_and_priority_follow_the_destination() {
    let document: Url = CHATURBATE.parse().unwrap();
    for (dest, url, accept, priority) in [
        (
            WireDestination::Script,
            "https://media.example-cdn.com/app.js",
            "*/*",
            "u=1",
        ),
        (
            WireDestination::Style,
            "https://media.example-cdn.com/app.css",
            "text/css,*/*;q=0.1",
            "u=0",
        ),
        (
            WireDestination::Image,
            "https://media.example-cdn.com/pic.avif",
            IMAGE_ACCEPT,
            "i",
        ),
    ] {
        let target: Url = url.parse().unwrap();
        let p = profile(
            WireClass::Subresource(dest),
            RequestMode::NoCors,
            RequestCredentials::SameOrigin,
            &target,
            Some(&document),
            "GET",
            None,
            false,
            UA_159,
            LANG,
            false,
            false,
            &[],
        );
        assert_eq!(p.value("accept"), Some(accept), "{dest:?}");
        assert_eq!(p.value("sec-fetch-dest"), dest_header(dest), "{dest:?}");
        assert_eq!(p.value("sec-fetch-mode"), Some("no-cors"), "{dest:?}");
        assert_eq!(p.value("priority"), Some(priority), "{dest:?}");
        // Cross-origin referer under strict-origin-when-cross-origin.
        assert_eq!(
            p.value("referer"),
            Some("https://chaturbate.com/"),
            "{dest:?}"
        );
        // A no-cors subresource never carries origin.
        assert!(!has(&p.order, "origin"), "{dest:?}");
    }
}

#[test]
fn h1_spelling_follows_the_measured_case() {
    // Measured navigation head (Host and Connection first).
    assert_eq!(h1_header_name("host"), "Host");
    assert_eq!(h1_header_name("connection"), "Connection");
    // The measured exception: the sec-ch-ua* names stay lowercase.
    assert_eq!(h1_header_name("sec-ch-ua"), "sec-ch-ua");
    assert_eq!(h1_header_name("sec-ch-ua-mobile"), "sec-ch-ua-mobile");
    assert_eq!(h1_header_name("sec-ch-ua-platform"), "sec-ch-ua-platform");
    assert_eq!(
        h1_header_name("upgrade-insecure-requests"),
        "Upgrade-Insecure-Requests"
    );
    assert_eq!(h1_header_name("user-agent"), "User-Agent");
    assert_eq!(h1_header_name("accept"), "Accept");
    assert_eq!(h1_header_name("sec-fetch-site"), "Sec-Fetch-Site");
    assert_eq!(h1_header_name("sec-fetch-mode"), "Sec-Fetch-Mode");
    assert_eq!(h1_header_name("sec-fetch-user"), "Sec-Fetch-User");
    assert_eq!(h1_header_name("sec-fetch-dest"), "Sec-Fetch-Dest");
    assert_eq!(h1_header_name("accept-encoding"), "Accept-Encoding");
    assert_eq!(h1_header_name("accept-language"), "Accept-Language");
    // Measured fetch and subresource head.
    assert_eq!(h1_header_name("origin"), "Origin");
    assert_eq!(
        h1_header_name("sec-fetch-storage-access"),
        "Sec-Fetch-Storage-Access"
    );
    assert_eq!(h1_header_name("referer"), "Referer");
    assert_eq!(h1_header_name("cookie"), "Cookie");
    // Measured preflight head.
    assert_eq!(
        h1_header_name("access-control-request-method"),
        "Access-Control-Request-Method"
    );
    assert_eq!(
        h1_header_name("access-control-request-headers"),
        "Access-Control-Request-Headers"
    );
    // Measured font head.
    assert_eq!(h1_header_name("origin"), "Origin");
    // A caller name passed in mixed case goes through the generic title case.
    assert_eq!(h1_header_name("X-Requested-With"), "X-Requested-With");
    assert_eq!(h1_header_name("x-requested-with"), "X-Requested-With");
}

fn dest_header(dest: WireDestination) -> Option<&'static str> {
    match dest {
        WireDestination::Script => Some("script"),
        WireDestination::Style => Some("style"),
        WireDestination::Image => Some("image"),
        WireDestination::Font => Some("font"),
    }
}

// The redirect rules, measured on Chromium 159 with raw heads (page origin
// 127.0.0.1:8080, same-site hop target on another port of the same host,
// cross-site hop target on 127.0.0.2): a redirected hop reports the stricter
// of document -> url and previous -> url, and a response whose origin
// differs from the document's origin redirecting to another origin taints
// the request, which sends Origin: null where it sends Origin at all and a
// document-origin referer.

#[test]
fn a_same_site_redirect_back_to_the_document_reports_same_site() {
    let document: Url = "http://127.0.0.1:8080/page".parse().unwrap();
    let previous: Url = "http://127.0.0.1:8081/redirect".parse().unwrap();
    let target: Url = "http://127.0.0.1:8080/back".parse().unwrap();
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        Some(&previous),
        true,
        false,
        false,
        LANG,
        &[],
    );
    assert_eq!(p.value("sec-fetch-site"), Some("same-site"));
    assert_eq!(p.value("origin"), Some("null"));
    assert_eq!(p.value("referer"), Some("http://127.0.0.1:8080/"));
}

#[test]
fn a_same_origin_redirect_chain_stays_same_origin_and_clean() {
    let document: Url = "http://127.0.0.1:8080/page".parse().unwrap();
    let previous: Url = "http://127.0.0.1:8080/a1".parse().unwrap();
    let target: Url = "http://127.0.0.1:8080/a2".parse().unwrap();
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        Some(&previous),
        false,
        false,
        false,
        LANG,
        &[],
    );
    assert_eq!(p.value("sec-fetch-site"), Some("same-origin"));
    assert_eq!(p.value("origin"), None);
    assert_eq!(p.value("referer"), Some("http://127.0.0.1:8080/page"));
}

#[test]
fn a_clean_chain_into_a_same_site_hop_carries_the_document_origin() {
    let document: Url = "http://127.0.0.1:8080/page".parse().unwrap();
    let previous: Url = "http://127.0.0.1:8080/s1".parse().unwrap();
    let target: Url = "http://127.0.0.1:8081/s2".parse().unwrap();
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        Some(&previous),
        false,
        false,
        false,
        LANG,
        &[],
    );
    assert_eq!(p.value("sec-fetch-site"), Some("same-site"));
    assert_eq!(p.value("origin"), Some("http://127.0.0.1:8080"));
}

#[test]
fn a_cross_site_hop_taints_the_next_hop_even_when_it_is_same_site() {
    let document: Url = "http://127.0.0.1:8080/page".parse().unwrap();
    let previous: Url = "http://127.0.0.2:8080/redirect".parse().unwrap();
    let target: Url = "http://127.0.0.2:8081/next".parse().unwrap();
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        Some(&previous),
        true,
        false,
        false,
        LANG,
        &[],
    );
    assert_eq!(p.value("sec-fetch-site"), Some("cross-site"));
    assert_eq!(p.value("origin"), Some("null"));
    assert_eq!(p.value("referer"), Some("http://127.0.0.1:8080/"));
}

#[test]
fn clean_same_origin_hops_do_not_taint_the_cross_site_hop() {
    let document: Url = "http://127.0.0.1:8080/page".parse().unwrap();
    let previous: Url = "http://127.0.0.1:8080/a2".parse().unwrap();
    let target: Url = "http://127.0.0.2:8080/cross".parse().unwrap();
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        Some(&previous),
        false,
        false,
        false,
        LANG,
        &[],
    );
    assert_eq!(p.value("sec-fetch-site"), Some("cross-site"));
    assert_eq!(p.value("origin"), Some("http://127.0.0.1:8080"));
}

#[test]
fn a_tainted_chain_landing_on_the_document_stays_cross_site() {
    let document: Url = "http://127.0.0.1:8080/page".parse().unwrap();
    let previous: Url = "http://127.0.0.2:8080/back2".parse().unwrap();
    let target: Url = "http://127.0.0.1:8080/land".parse().unwrap();
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "GET",
        Some(&previous),
        true,
        false,
        false,
        LANG,
        &[],
    );
    assert_eq!(p.value("sec-fetch-site"), Some("cross-site"));
    assert_eq!(p.value("origin"), Some("null"));
    assert_eq!(p.value("referer"), Some("http://127.0.0.1:8080/"));
}

// The Fetch origin rule: a request whose method is neither GET nor HEAD
// carries Origin whatever its site, in the measured slot after accept,
// before sec-fetch-site.
#[test]
fn a_same_origin_post_carries_the_document_origin() {
    let document: Url = "http://127.0.0.1:8080/accounts/login".parse().unwrap();
    let target: Url = "http://127.0.0.1:8080/api/user".parse().unwrap();
    let p = fetch(
        RequestCredentials::SameOrigin,
        &target,
        Some(&document),
        "POST",
        None,
        false,
        false,
        false,
        LANG,
        &[],
    );
    assert_eq!(p.value("origin"), Some("http://127.0.0.1:8080"));
    let position = p.order.iter().position(|name| name == "origin").unwrap();
    assert_eq!(p.order[position - 1], "accept");
    assert_eq!(p.order[position + 1], "sec-fetch-site");
    // The origin rule does not open the storage-access header.
    assert!(!has(&p.order, "sec-fetch-storage-access"));
}

// sec-fetch-user belongs to the navigation the browser started. A navigation
// the page's script started without a user gesture carries none (measured on
// Chromium 159, HTTP/1.1: an iframe whose script sets location.href sends the
// navigation set without Sec-Fetch-User, with the frame document as referer);
// a top-level script navigation is the same class minus the user header.
#[test]
fn a_script_started_top_level_navigation_carries_no_sec_fetch_user() {
    let document: Url = "http://127.0.0.1:8080/page?k=navigate-top".parse().unwrap();
    let target: Url = "http://127.0.0.1:8080/next".parse().unwrap();
    let p = wire_profile(&WireRequest {
        class: WireClass::TopLevelNavigation,
        mode: RequestMode::Navigate,
        credentials: RequestCredentials::Include,
        url: &target,
        document: Some(&document),
        method: "GET",
        browser_started: false,
        has_body: false,
        previous_url: None,
        origin_tainted: false,
        user_agent: UA_159,
        accept_language: LANG,
        has_cookie: false,
        cross_site_to_top_level_site: false,
        caller_headers: &[],
    });
    assert!(!has_ci(&p.order, "sec-fetch-user"));
    assert_eq!(p.value("sec-fetch-user"), None);
    assert_eq!(p.value("sec-fetch-site"), Some("same-origin"));
    assert_eq!(p.value("sec-fetch-mode"), Some("navigate"));
    assert_eq!(p.value("sec-fetch-dest"), Some("document"));
    assert_eq!(
        p.value("referer"),
        Some("http://127.0.0.1:8080/page?k=navigate-top")
    );
}

// An iframe navigation is the page's work even when a flag says
// browser-started: the User slot only exists in the top-level tables.
#[test]
fn an_iframe_navigation_never_carries_sec_fetch_user() {
    let document: Url = "http://127.0.0.1:8080/page".parse().unwrap();
    let target: Url = "http://127.0.0.1:8080/frame".parse().unwrap();
    let p = wire_profile(&WireRequest {
        class: WireClass::IframeNavigation,
        mode: RequestMode::Navigate,
        credentials: RequestCredentials::Include,
        url: &target,
        document: Some(&document),
        method: "GET",
        browser_started: true,
        has_body: false,
        previous_url: None,
        origin_tainted: false,
        user_agent: UA_159,
        accept_language: LANG,
        has_cookie: false,
        cross_site_to_top_level_site: false,
        caller_headers: &[],
    });
    assert!(!has_ci(&p.order, "sec-fetch-user"));
    assert_eq!(p.value("sec-fetch-dest"), Some("iframe"));
    assert_eq!(p.value("sec-fetch-site"), Some("same-origin"));
}

// The content-length slot: third on HTTP/1.1, right after Connection
// (measured on a fetch POST, an XHR POST and a form POST navigation), first
// on HTTP/2 after the pseudo-headers (measured on a fetch POST).
// Without a body the slot is not on the wire at all, and the profile owns no
// value for it: the HTTP stack writes the length of the body it has.
#[test]
fn the_content_length_slot_sits_after_connection_on_http1_and_first_on_http2() {
    let document: Url = "http://127.0.0.1:8080/page".parse().unwrap();
    let target: Url = "http://127.0.0.1:8080/api/user".parse().unwrap();
    let request = |has_body| {
        wire_profile(&WireRequest {
            class: WireClass::ScriptFetch,
            mode: RequestMode::Cors,
            credentials: RequestCredentials::SameOrigin,
            url: &target,
            document: Some(&document),
            method: "POST",
            browser_started: false,
            has_body,
            previous_url: None,
            origin_tainted: false,
            user_agent: UA_159,
            accept_language: LANG,
            has_cookie: false,
            cross_site_to_top_level_site: false,
            caller_headers: &[],
        })
    };
    let with_body = request(true);
    assert_eq!(with_body.order_h1[0], "Host");
    assert_eq!(with_body.order_h1[1], "Connection");
    assert_eq!(with_body.order_h1[2], "Content-Length");
    assert_eq!(with_body.order_h1[3], "sec-ch-ua-platform");
    assert_eq!(with_body.order[0], "content-length");
    assert_eq!(with_body.order[1], "sec-ch-ua-platform");
    assert_eq!(with_body.value("content-length"), None);

    let without_body = request(false);
    assert!(!has_ci(&without_body.order, "content-length"));
    assert!(!has_ci(&without_body.order_h1, "content-length"));
}

// Measured on Chromium 159: a same-origin fetch POST with a string body
// carries content-type after sec-ch-ua, before sec-ch-ua-mobile, on HTTP/1.1
// and on HTTP/2 alike. It is the one caller header with a slot of its own:
// it never rides the caller anchor, wherever the caller sorted it.
#[test]
fn a_caller_content_type_has_its_own_slot_after_sec_ch_ua() {
    let document: Url = CHATURBATE.parse().unwrap();
    let target: Url = "https://chaturbate.com/api/post".parse().unwrap();
    let p = wire_profile(&WireRequest {
        class: WireClass::ScriptFetch,
        mode: RequestMode::Cors,
        credentials: RequestCredentials::SameOrigin,
        url: &target,
        document: Some(&document),
        method: "POST",
        browser_started: false,
        has_body: true,
        previous_url: None,
        origin_tainted: false,
        user_agent: UA_159,
        accept_language: LANG,
        has_cookie: false,
        cross_site_to_top_level_site: false,
        caller_headers: &["content-type", "x-requested-with"],
    });
    assert_eq!(
        p.order,
        vec![
            "content-length",
            "sec-ch-ua-platform",
            "x-requested-with",
            "user-agent",
            "sec-ch-ua",
            "content-type",
            "sec-ch-ua-mobile",
            "accept",
            "origin",
            "sec-fetch-site",
            "sec-fetch-mode",
            "sec-fetch-dest",
            "referer",
            "accept-encoding",
            "accept-language",
            "priority",
        ]
    );
    assert_eq!(
        p.order_h1,
        vec![
            "Host",
            "Connection",
            "Content-Length",
            "sec-ch-ua-platform",
            "x-requested-with",
            "User-Agent",
            "sec-ch-ua",
            "Content-Type",
            "sec-ch-ua-mobile",
            "Accept",
            "Origin",
            "Sec-Fetch-Site",
            "Sec-Fetch-Mode",
            "Sec-Fetch-Dest",
            "Referer",
            "Accept-Encoding",
            "Accept-Language",
        ]
    );
    // The value is the caller's; the profile owns the slot only.
    assert_eq!(p.value("content-type"), None);
}

// The measured head of a form POST navigation started by a frame's script
// (Chromium 159, HTTP/1.1, no user gesture): content-length third, Origin
// between user-agent and accept (not after accept as on a fetch), no
// sec-fetch-user, the frame document as referer, content-type after
// upgrade-insecure-requests. The same head also carried cache-control:
// no-cache after content-length; that one is not the profile's.
#[test]
fn a_form_post_navigation_carries_the_origin_between_user_agent_and_accept() {
    let document: Url = "http://127.0.0.1:8080/frame?k=form".parse().unwrap();
    let target: Url = "http://127.0.0.1:8080/land?k=js-form".parse().unwrap();
    let p = wire_profile(&WireRequest {
        class: WireClass::IframeNavigation,
        mode: RequestMode::Navigate,
        credentials: RequestCredentials::Include,
        url: &target,
        document: Some(&document),
        method: "POST",
        browser_started: false,
        has_body: true,
        previous_url: None,
        origin_tainted: false,
        user_agent: UA_159,
        accept_language: LANG,
        has_cookie: false,
        cross_site_to_top_level_site: false,
        caller_headers: &["content-type"],
    });
    assert_eq!(
        p.order_h1,
        vec![
            "Host",
            "Connection",
            "Content-Length",
            "sec-ch-ua",
            "sec-ch-ua-mobile",
            "sec-ch-ua-platform",
            "Upgrade-Insecure-Requests",
            "Content-Type",
            "User-Agent",
            "Origin",
            "Accept",
            "Sec-Fetch-Site",
            "Sec-Fetch-Mode",
            "Sec-Fetch-Dest",
            "Referer",
            "Accept-Encoding",
            "Accept-Language",
        ]
    );
    assert_eq!(p.value("origin"), Some("http://127.0.0.1:8080"));
    assert_eq!(p.value("sec-fetch-dest"), Some("iframe"));
    assert_eq!(p.value("sec-fetch-site"), Some("same-origin"));
    assert!(!has_ci(&p.order, "sec-fetch-user"));
    assert_eq!(
        p.value("referer"),
        Some("http://127.0.0.1:8080/frame?k=form")
    );
}
