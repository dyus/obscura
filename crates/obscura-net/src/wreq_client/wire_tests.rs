//! The wire tests of the profiled senders, the series' own: every class
//! the wire profile signs, line by line against a raw listener, and the
//! handshake of the page's WebSocket. A child module of `wreq_client` in a
//! file of its own, so the test module upstream maintains stays as upstream
//! has it across a rebase.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use super::{StealthHttpClient, WireFacts, websocket_accept};
use crate::client::{RequestCredentials, RequestMode, ResourceRequest, ResourceType};
use crate::cookies::{CookieJar, SameSiteContext};
use crate::wire_profile::WireClass;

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
/// answers `ok`. `host` picks the loopback address (127.0.0.1 for the page's
/// own site, 127.0.0.2 for a genuinely cross-site target, the way the stand
/// distinguishes the two). `response_headers` go into the response head
/// verbatim, so a CORS-mode class can pass the response check the senders
/// run.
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
