//! The wire profile: for every request class of the stealth client, the exact
//! header set, values, and wire order that match Chromium 159.0.8154.58 as
//! measured on the local loopback stand. Senders call [`wire_profile`] with
//! the request's facts and get both protocol views of the header order plus
//! the values the profile owns; they fill in the rest by name: the page
//! jar's cookie, the caller's own headers (an explicit accept,
//! x-requested-with, the preflight's access-control-request-*, the
//! handshake's origin and sec-websocket-key).
//!
//! The emulation's client defaults are switched off per request
//! (`default_headers(false)` removes user-agent, the client hints and
//! accept-encoding together), so each class describes the complete set. TLS
//! and HTTP/2 options of the emulation are not touched here.
//!
//! A sender never knows the protocol when it builds a request (the pooled
//! connection decides), so one call returns both views. `order` is the
//! HTTP/2 header order after the pseudo-headers (`:method :authority
//! :scheme :path`), lowercase. `order_h1` is the HTTP/1.1 head as Chromium
//! writes it: `Host` and `Connection` first, then the same order without
//! `priority` in the measured letter case, every word capitalized except
//! the sec-ch-ua* names ([`h1_header_name`]). The WebSocket handshake has
//! one table: its `order` is the lowercase form, `order_h1` the cased form.
//! The profile owns `host` and `connection` (the request URL's authority,
//! and `keep-alive`, `Upgrade` for the handshake), so caller headers of
//! those names are ignored.

use std::borrow::Cow;

use url::Url;

use crate::client::{
    chrome_client_hints, request_referrer, RequestCredentials, RequestMode, ResourceType,
};
use crate::cookies::same_site;
use crate::stealth_platform::StealthPlatform;

use self::Slot::*;

/// A request class of the stealth client. The measured reference table has
/// one row per class; the class decides the header order, the `accept`,
/// `sec-fetch-dest` and `priority` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireClass {
    /// A top-level document navigation. Carries `sec-fetch-user: ?1`.
    TopLevelNavigation,
    /// An iframe navigation. The same header set as the top level, without
    /// `sec-fetch-user`.
    IframeNavigation,
    /// A no-cors subresource (`<script>`, `<link rel=stylesheet>`, `<img>`,
    /// favicon). Fonts are their own destination because their order differs:
    /// `origin` comes before the client hints.
    Subresource(WireDestination),
    /// fetch()/XHR from page script, including `Runtime.evaluate`.
    ScriptFetch,
    /// The CORS preflight OPTIONS. No client hints, no cookie.
    Preflight,
    /// The page's WebSocket handshake. Always an HTTP/1.1 Upgrade, also for a
    /// site that speaks HTTP/2.
    WebSocketHandshake,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireDestination {
    Script,
    Style,
    Image,
    Font,
}

/// The wire class of a fetch resource type: one mapping for every transport,
/// so the plain and the stealth sender and the scripted fetch route never
/// disagree on a request's class.
pub fn wire_class_of(resource_type: ResourceType) -> WireClass {
    match resource_type {
        ResourceType::Document => WireClass::TopLevelNavigation,
        ResourceType::Font => WireClass::Subresource(WireDestination::Font),
        ResourceType::Script => WireClass::Subresource(WireDestination::Script),
        ResourceType::Stylesheet => WireClass::Subresource(WireDestination::Style),
        ResourceType::Image => WireClass::Subresource(WireDestination::Image),
        ResourceType::Xhr | ResourceType::Fetch | ResourceType::Other => WireClass::ScriptFetch,
    }
}

/// The facts of one request. The senders fill it from their `ResourceRequest`
/// plus the header names they supply themselves.
#[derive(Debug, Clone)]
pub struct WireRequest<'a> {
    pub class: WireClass,
    pub mode: RequestMode,
    pub credentials: RequestCredentials,
    /// The request URL as it goes on the wire, per redirect hop.
    pub url: &'a Url,
    /// The document (initiator environment) the request belongs to. `None`
    /// for a first top-level navigation, which is what makes
    /// `sec-fetch-site: none`.
    pub document: Option<&'a Url>,
    /// The request method as it goes on the wire ("GET", "POST", ...).
    /// The Origin rule needs it: a method that is neither GET nor HEAD
    /// carries Origin whatever its site.
    pub method: &'a str,
    /// Whether the browser itself started this navigation (a command-line
    /// URL, CDP `Page.navigate`, `Target.createTarget`). Only navigations
    /// the browser started carry `sec-fetch-user: ?1`; a navigation the
    /// page's script started without a user gesture (location.href,
    /// form.submit(), window.open, meta refresh) carries none (measured on
    /// Chromium 159, HTTP/1.1: an iframe whose script sets location.href
    /// sends the navigation set without Sec-Fetch-User). Not a navigation
    /// fact for any other class: the slot only exists in the top-level
    /// navigation tables.
    pub browser_started: bool,
    /// Whether the request carries a body on the wire, which decides the
    /// `content-length` slot. Chromium 159 puts it third on HTTP/1.1,
    /// right after `Connection` (measured: fetch POST, XHR POST and a form
    /// POST navigation), and first on HTTP/2, right after the
    /// pseudo-headers (measured: a fetch POST).
    pub has_body: bool,
    /// The URL of the response being redirected; `None` on a first hop.
    /// A redirected hop's `sec-fetch-site` is the stricter of
    /// `document -> url` and `previous_url -> url`, with same-origin <
    /// same-site < cross-site (measured: a same-site redirect back to a
    /// same-origin document reports same-site, a cross-site hop keeps
    /// every later hop cross-site).
    pub previous_url: Option<&'a Url>,
    /// Whether a cross-origin redirect has tainted the request's origin:
    /// a response whose origin differs from the document's origin
    /// redirected to a URL whose origin differs from that response's
    /// origin. A tainted request sends `Origin: null` where it sends
    /// Origin at all, and its referer is the document origin with a
    /// slash.
    pub origin_tainted: bool,
    /// The User-Agent on the wire. The client hints derive from it.
    pub user_agent: &'a str,
    /// The client's configured `accept-language` (default
    /// `en-US,en;q=0.9`). The senders pass theirs so an override survives
    /// the switched-off client defaults.
    pub accept_language: &'a str,
    /// Whether the page's cookie jar yields a Cookie header for `url`. The
    /// jar value stays with the sender; the profile owns the slot position.
    pub has_cookie: bool,
    /// Whether the request URL is cross-site to the top-level site (the
    /// top-level page's site-for-cookies). Its own input on purpose:
    /// `sec-fetch-site` is computed against the initiator, while Chromium
    /// decides `sec-fetch-storage-access` against the top-level site, so a
    /// fetch from a cross-site iframe that is same-site to the initiator
    /// carries `sec-fetch-site: same-site` together with
    /// `sec-fetch-storage-access: active`.
    pub cross_site_to_top_level_site: bool,
    /// Names of the headers the caller supplies values for, in the spelling
    /// the caller used: Chromium lowercases them on HTTP/2 and preserves
    /// them on HTTP/1.1, so `order` carries the lowercase form and
    /// `order_h1` the caller's. They are matched against the tables
    /// case-insensitively: an explicit accept, x-requested-with, the
    /// preflight's access-control-request-*, the handshake's origin /
    /// sec-websocket-key. A name the profile also owns keeps its slot but
    /// drops the profile's value for that request. `host` and `connection`
    /// and the cookie are the profile's outright; headers of those names
    /// never go here (the cookie comes through `has_cookie`, host and
    /// connection are ignored if passed).
    pub caller_headers: &'a [&'a str],
}

/// The answer for one request: both protocol views of the wire order and the
/// values of the headers the profile owns. The sender fills its own values
/// at the names it passed in `caller_headers` and the jar's cookie at
/// `cookie`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireProfile<'a> {
    /// The HTTP/2 header order after the pseudo-headers (`:method :authority
    /// :scheme :path`), lowercase; caller header names lowercased.
    pub order: Vec<Cow<'a, str>>,
    /// The HTTP/1.1 head as Chromium writes it: `Host`, `Connection`, then
    /// the same order without `priority` in the measured letter case; caller
    /// header names keep the spelling the caller used. The handshake is its
    /// own table: `order` is its lowercase form, `order_h1` its cased form.
    pub order_h1: Vec<Cow<'a, str>>,
    /// Values of the headers the profile owns, keyed by lowercase name and
    /// covering both views (`host`, `connection` and `priority` included).
    /// Headers the caller supplied and the cookie are not here.
    pub values: Vec<(&'a str, String)>,
    /// false when the client hints came from the upstream formula because no
    /// measurement exists for this UA major; the stand reports such requests.
    pub client_hints_measured: bool,
}

impl<'a> WireProfile<'a> {
    /// The value of a profile-owned header, `None` for headers the sender
    /// supplies (its own caller headers and the cookie).
    pub fn value(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(owned, _)| owned.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Build the wire profile of one request: both protocol views in one call.
pub fn wire_profile<'a>(request: &WireRequest<'a>) -> WireProfile<'a> {
    let site = sec_fetch_site(request);
    let referer = referer_header(request);
    let origin = origin_header(
        request.class,
        request.mode,
        site,
        request.url,
        request.document,
        request.method,
        request.origin_tainted,
    );
    // Chromium 159 sends `sec-fetch-storage-access: active` if and only if
    // the credentials mode is include and the URL is cross-site to the
    // top-level site; the relation to the initiator (sec-fetch-site) does
    // not decide it.
    let storage_access =
        request.credentials == RequestCredentials::Include && request.cross_site_to_top_level_site;
    let (sec_ch_ua, measured) = client_hints(request.user_agent);
    let platform = StealthPlatform::from_user_agent(request.user_agent);
    let sec_ch_ua_platform = format!("\"{}\"", platform.ua_platform());
    // The mobile hint follows the emulated platform by the rule upstream's
    // own client hints use: an Android phone layout sends `?1`.
    let sec_ch_ua_mobile = if platform.is_phone(request.user_agent) { "?1" } else { "?0" };
    let facts = SlotFacts {
        caller: request.caller_headers,
        origin_present: origin.is_some(),
        referer_present: referer.is_some(),
        storage_access,
        has_cookie: request.has_cookie,
        has_body: request.has_body,
        browser_started: request.browser_started,
    };
    let h2_slots = h2_table(request.class);
    let h1_slots = h1_table(request.class);
    let mut order = resolve_slots(h2_slots, View::Http2, &facts);
    let mut order_h1 = resolve_slots(h1_slots, View::Http1, &facts);
    if request.class == WireClass::WebSocketHandshake && request.has_cookie {
        // Measured position, see HANDSHAKE_COOKIE_AFTER.
        for (list, cookie) in [
            (&mut order, Cow::Borrowed("cookie")),
            (&mut order_h1, h1_header_name("cookie")),
        ] {
            match list
                .iter()
                .position(|name| name.eq_ignore_ascii_case(HANDSHAKE_COOKIE_AFTER))
            {
                Some(pos) => list.insert(pos + 1, cookie),
                None => list.push(cookie),
            }
        }
    }

    let mut values: Vec<(&'a str, String)> = Vec::new();
    for slot in h2_slots.iter().chain(h1_slots.iter()) {
        let name = match *slot {
            H(name) => name,
            Origin if origin.is_some() => "origin",
            Referer if referer.is_some() => "referer",
            StorageAccess if storage_access => "sec-fetch-storage-access",
            User if request.browser_started => "sec-fetch-user",
            _ => continue,
        };
        if caller_supplied(request.caller_headers, name) && !owned_outright(name) {
            // The caller's value replaces the profile's at the same slot.
            continue;
        }
        if values.iter().any(|(existing, _)| *existing == name) {
            continue;
        }
        if let Some(value) = owned_value(
            name,
            request,
            site,
            &referer,
            &origin,
            &sec_ch_ua,
            &sec_ch_ua_platform,
            sec_ch_ua_mobile,
        ) {
            values.push((name, value));
        }
    }

    WireProfile {
        order,
        order_h1,
        values,
        client_hints_measured: measured,
    }
}

/// One entry of a class's wire table. `H` headers are always on the wire and
/// profile-owned; the conditional slots resolve against the request facts.
#[derive(Clone, Copy)]
enum Slot {
    /// Always present; the profile owns the value.
    H(&'static str),
    /// Present when the caller supplies it; the value is the caller's.
    Caller(&'static str),
    /// `content-length`, present when the request carries a body. The
    /// profile owns the slot only: the value is the one the HTTP stack
    /// writes for the body, so it is read from the request's header map at
    /// write time and never enters `values`.
    ContentLength,
    /// `content-type`, present when the caller supplies it: the
    /// `text/plain;charset=UTF-8` the Fetch algorithm gives a string body,
    /// the enctype of a form POST navigation. Chromium gives it a slot of its
    /// own, it does not ride the caller anchor (measured on Chromium 159:
    /// a fetch POST on HTTP/1.1 and HTTP/2, a form POST navigation on
    /// HTTP/1.1).
    ContentType,
    /// `sec-fetch-user: ?1`, only on a navigation the browser started.
    User,
    /// Where the caller's own headers (x-requested-with and friends) go.
    ///
    /// NOTE: Chromium's slot for a caller-supplied header depends on the
    /// header's NAME, not on the protocol or the request class. Measured
    /// with Chromium 159 on loopback, one fetch per name: before
    /// sec-ch-ua-platform for x-sig-stand, x-aaa, x-test, abc; between
    /// sec-ch-ua-platform and user-agent for x-requested-with, x-zzz, x-c,
    /// x-f; between sec-ch-ua and sec-ch-ua-mobile for x-api-key, x-a;
    /// between sec-ch-ua-mobile and accept for zzz, x-b, x-e. The profile
    /// uses the slot measured for x-requested-with, the common XHR marker,
    /// for every caller header. That is a known deviation for the other
    /// names.
    CallerAnchor,
    /// Present by the origin rule of the reference table.
    Origin,
    /// Present when the referrer policy yields one.
    Referer,
    /// `sec-fetch-storage-access: active`, cross-site credentials include only.
    StorageAccess,
    /// The page jar's cookie slot.
    Cookie,
}

// Measured Chromium 159.0.8154.58, loopback stand; order is what the server
// saw after the pseudo-headers. Top-level navigation: sec-ch-ua
// sec-ch-ua-mobile sec-ch-ua-platform upgrade-insecure-requests user-agent
// accept sec-fetch-site sec-fetch-mode sec-fetch-user sec-fetch-dest
// accept-encoding accept-language priority (u=0, i). The measured navigation
// had no referrer and no cookie; the referer and cookie slots sit where the
// iframe row and the rest of the table place it. sec-fetch-user belongs to
// the class only for a navigation the browser started (the User slot).
// The measured navigation carried no body; the content-length slot sits
// where the POST measurement places it (after host connection on HTTP/1.1;
// first on HTTP/2).
const TOP_LEVEL_NAVIGATION_H2: &[Slot] = &[
    ContentLength,
    H("sec-ch-ua"),
    H("sec-ch-ua-mobile"),
    H("sec-ch-ua-platform"),
    CallerAnchor,
    H("upgrade-insecure-requests"),
    ContentType,
    H("user-agent"),
    Origin,
    H("accept"),
    H("sec-fetch-site"),
    H("sec-fetch-mode"),
    User,
    H("sec-fetch-dest"),
    Referer,
    H("accept-encoding"),
    H("accept-language"),
    Cookie,
    H("priority"),
];

// The caller-header anchor of the navigation rows is unmeasured; it sits
// after the client hints like everywhere else. The origin slot is measured
// on a POST navigation (a form submitted by a frame's script, Chromium 159,
// HTTP/1.1): between user-agent and accept, not after accept as on a fetch.
// That head also carried cache-control: no-cache right after content-length
// and content-type after upgrade-insecure-requests (the ContentType slot);
// the cache-control of a form POST is not modelled here.
const TOP_LEVEL_NAVIGATION_H1: &[Slot] = &[
    H("host"),
    H("connection"),
    ContentLength,
    H("sec-ch-ua"),
    H("sec-ch-ua-mobile"),
    H("sec-ch-ua-platform"),
    CallerAnchor,
    H("upgrade-insecure-requests"),
    ContentType,
    H("user-agent"),
    Origin,
    H("accept"),
    H("sec-fetch-site"),
    H("sec-fetch-mode"),
    User,
    H("sec-fetch-dest"),
    Referer,
    H("accept-encoding"),
    H("accept-language"),
    Cookie,
];

// Measured iframe navigation (priority u=0, i), cookie last. An iframe
// navigation to a URL cross-site to the top-level site also carries
// sec-fetch-storage-access: active after sec-fetch-dest, like a credentialed
// fetch. Never sec-fetch-user: the frame load is the page's work, not a
// browser-started navigation.
const IFRAME_NAVIGATION_H2: &[Slot] = &[
    ContentLength,
    H("sec-ch-ua"),
    H("sec-ch-ua-mobile"),
    H("sec-ch-ua-platform"),
    CallerAnchor,
    H("upgrade-insecure-requests"),
    ContentType,
    H("user-agent"),
    Origin,
    H("accept"),
    H("sec-fetch-site"),
    H("sec-fetch-mode"),
    H("sec-fetch-dest"),
    StorageAccess,
    Referer,
    H("accept-encoding"),
    H("accept-language"),
    Cookie,
    H("priority"),
];

const IFRAME_NAVIGATION_H1: &[Slot] = &[
    H("host"),
    H("connection"),
    ContentLength,
    H("sec-ch-ua"),
    H("sec-ch-ua-mobile"),
    H("sec-ch-ua-platform"),
    CallerAnchor,
    H("upgrade-insecure-requests"),
    ContentType,
    H("user-agent"),
    Origin,
    H("accept"),
    H("sec-fetch-site"),
    H("sec-fetch-mode"),
    H("sec-fetch-dest"),
    StorageAccess,
    Referer,
    H("accept-encoding"),
    H("accept-language"),
    Cookie,
];

// Measured fetch/XHR (priority u=1, i): the client hints sit platform-first
// here, unlike navigation, and cross-site requests carry origin after
// accept. ScriptFetch and the script/style/image subresources share the
// order; their values differ by destination. The caller header sits after
// sec-ch-ua-platform, before user-agent, on both protocols (measured 2026-12-
// 17 h2 capture: sec-ch-ua-platform x-requested-with user-agent sec-ch-ua
// sec-ch-ua-mobile accept origin sec-fetch-site ...).
const FETCH_ORDER_H2: &[Slot] = &[
    ContentLength,
    H("sec-ch-ua-platform"),
    CallerAnchor,
    H("user-agent"),
    H("sec-ch-ua"),
    ContentType,
    H("sec-ch-ua-mobile"),
    H("accept"),
    Origin,
    H("sec-fetch-site"),
    H("sec-fetch-mode"),
    H("sec-fetch-dest"),
    StorageAccess,
    Referer,
    H("accept-encoding"),
    H("accept-language"),
    Cookie,
    H("priority"),
];

const FETCH_ORDER_H1: &[Slot] = &[
    H("host"),
    H("connection"),
    ContentLength,
    H("sec-ch-ua-platform"),
    CallerAnchor,
    H("user-agent"),
    H("sec-ch-ua"),
    ContentType,
    H("sec-ch-ua-mobile"),
    H("accept"),
    Origin,
    H("sec-fetch-site"),
    H("sec-fetch-mode"),
    H("sec-fetch-dest"),
    StorageAccess,
    Referer,
    H("accept-encoding"),
    H("accept-language"),
    Cookie,
];

// Fonts are CORS mode and carry origin first, right after :path on HTTP/2
// (after host connection on HTTP/1.1), before the client hints, even when
// same-origin (priority u=0). A font POST is unmeasured; the content-length
// slot keeps the measured position of the other classes, behind origin.
const FONT_H2: &[Slot] = &[
    ContentLength,
    Origin,
    H("sec-ch-ua-platform"),
    CallerAnchor,
    H("user-agent"),
    H("sec-ch-ua"),
    ContentType,
    H("sec-ch-ua-mobile"),
    H("accept"),
    H("sec-fetch-site"),
    H("sec-fetch-mode"),
    H("sec-fetch-dest"),
    StorageAccess,
    Referer,
    H("accept-encoding"),
    H("accept-language"),
    Cookie,
    H("priority"),
];

const FONT_H1: &[Slot] = &[
    H("host"),
    H("connection"),
    ContentLength,
    Origin,
    H("sec-ch-ua-platform"),
    CallerAnchor,
    H("user-agent"),
    H("sec-ch-ua"),
    ContentType,
    H("sec-ch-ua-mobile"),
    H("accept"),
    H("sec-fetch-site"),
    H("sec-fetch-mode"),
    H("sec-fetch-dest"),
    StorageAccess,
    Referer,
    H("accept-encoding"),
    H("accept-language"),
    Cookie,
];

// Measured preflight OPTIONS (priority u=1, i): no client hints, no cookie;
// sec-fetch-mode comes before sec-fetch-site here.
const PREFLIGHT_H2: &[Slot] = &[
    ContentLength,
    H("accept"),
    Caller("access-control-request-method"),
    Caller("access-control-request-headers"),
    CallerAnchor,
    Origin,
    H("user-agent"),
    H("sec-fetch-mode"),
    H("sec-fetch-site"),
    H("sec-fetch-dest"),
    Referer,
    H("accept-encoding"),
    H("accept-language"),
    H("priority"),
];

const PREFLIGHT_H1: &[Slot] = &[
    H("host"),
    H("connection"),
    ContentLength,
    H("accept"),
    Caller("access-control-request-method"),
    Caller("access-control-request-headers"),
    CallerAnchor,
    Origin,
    H("user-agent"),
    H("sec-fetch-mode"),
    H("sec-fetch-site"),
    H("sec-fetch-dest"),
    Referer,
    H("accept-encoding"),
    H("accept-language"),
];

// Measured WebSocket handshake: an HTTP/1.1 Upgrade even on a site that
// speaks HTTP/2, so there is no h2 table. No client hints, no sec-fetch-*,
// no accept, no referer, no priority, and no content-length slot: an Upgrade
// request carries no body. This fork does not offer
// sec-websocket-extensions (the WebSocket library cannot do the extension),
// so the profile does not list it. The names' letter case is measured too
// (Chromium 159, loopback, 2026-12-18): Host, Connection, Pragma,
// Cache-Control, User-Agent, Upgrade, Origin, Sec-WebSocket-Version,
// Accept-Encoding, Accept-Language, Cookie, Sec-WebSocket-Key.
const WEBSOCKET_HANDSHAKE_H1: &[Slot] = &[
    H("host"),
    H("connection"),
    H("pragma"),
    H("cache-control"),
    H("user-agent"),
    H("upgrade"),
    Caller("origin"),
    H("sec-websocket-version"),
    H("accept-encoding"),
    H("accept-language"),
    Caller("sec-websocket-key"),
];

/// The handshake carries the page jar's cookie like every class: between
/// accept-language and sec-websocket-key, measured on a same-origin handshake
/// with a cookie set (Chromium 159, loopback, 2026-12-18). The cookie is
/// inserted right after this header.
const HANDSHAKE_COOKIE_AFTER: &str = "accept-language";

fn h2_table(class: WireClass) -> &'static [Slot] {
    match class {
        WireClass::TopLevelNavigation => TOP_LEVEL_NAVIGATION_H2,
        WireClass::IframeNavigation => IFRAME_NAVIGATION_H2,
        WireClass::ScriptFetch => FETCH_ORDER_H2,
        WireClass::Subresource(WireDestination::Font) => FONT_H2,
        WireClass::Subresource(_) => FETCH_ORDER_H2,
        WireClass::Preflight => PREFLIGHT_H2,
        // The handshake never goes out on HTTP/2; its lowercase order comes
        // from the same table.
        WireClass::WebSocketHandshake => WEBSOCKET_HANDSHAKE_H1,
    }
}

fn h1_table(class: WireClass) -> &'static [Slot] {
    match class {
        WireClass::TopLevelNavigation => TOP_LEVEL_NAVIGATION_H1,
        WireClass::IframeNavigation => IFRAME_NAVIGATION_H1,
        WireClass::ScriptFetch => FETCH_ORDER_H1,
        WireClass::Subresource(WireDestination::Font) => FONT_H1,
        WireClass::Subresource(_) => FETCH_ORDER_H1,
        WireClass::Preflight => PREFLIGHT_H1,
        WireClass::WebSocketHandshake => WEBSOCKET_HANDSHAKE_H1,
    }
}

/// Which protocol view a table resolves into.
#[derive(Clone, Copy)]
enum View {
    Http2,
    Http1,
}

/// What the conditional slots of a class table are resolved against.
struct SlotFacts<'a> {
    caller: &'a [&'a str],
    origin_present: bool,
    referer_present: bool,
    storage_access: bool,
    has_cookie: bool,
    has_body: bool,
    browser_started: bool,
}

/// Resolve one protocol view of a class table: the conditional slots against
/// the request facts, the caller headers at their slots. `View::Http2` gives
/// the lowercase names, `View::Http1` the measured letter case with caller
/// names kept as written.
fn resolve_slots<'a>(slots: &[Slot], view: View, facts: &SlotFacts<'a>) -> Vec<Cow<'a, str>> {
    let caller = facts.caller;
    let mut order = Vec::with_capacity(slots.len() + caller.len());
    for slot in slots {
        match *slot {
            H(name) => order.push(cased(name, view)),
            Caller(name) => {
                if caller_supplied(caller, name) {
                    order.push(cased(name, view));
                }
            }
            ContentLength => {
                if facts.has_body {
                    order.push(cased("content-length", view));
                }
            }
            User => {
                if facts.browser_started {
                    order.push(cased("sec-fetch-user", view));
                }
            }
            ContentType => {
                if caller_supplied(caller, "content-type") {
                    order.push(cased("content-type", view));
                }
            }
            CallerAnchor => order.extend(
                caller
                    .iter()
                    .copied()
                    .filter(|name| !is_rule_slot(name) && !is_table_name(slots, name))
                    .map(|name| caller_name(name, view)),
            ),
            Origin => {
                if caller_supplied(caller, "origin") || facts.origin_present {
                    order.push(cased("origin", view));
                }
            }
            Referer => {
                if caller_supplied(caller, "referer") || facts.referer_present {
                    order.push(cased("referer", view));
                }
            }
            StorageAccess => {
                if facts.storage_access {
                    order.push(cased("sec-fetch-storage-access", view));
                }
            }
            Cookie => {
                if facts.has_cookie {
                    order.push(cased("cookie", view));
                }
            }
        }
    }
    order
}

fn cased(name: &'static str, view: View) -> Cow<'static, str> {
    match view {
        View::Http2 => Cow::Borrowed(name),
        View::Http1 => h1_header_name(name),
    }
}

fn caller_name<'a>(name: &'a str, view: View) -> Cow<'a, str> {
    match view {
        View::Http2 => lowered(name),
        View::Http1 => Cow::Borrowed(name),
    }
}

/// The HTTP/1.1 spelling of a header name: every word of a hyphenated name
/// capitalized, except the sec-ch-ua* names, which stay lowercase. Measured
/// on Chromium 159, HTTP/1.1, loopback, 2026-12-18, for the navigation,
/// fetch/subresource, preflight, font and WebSocket handshake lists; the
/// known profile names come back borrowed, anything else (a caller header)
/// is title-cased into an owned string.
pub fn h1_header_name(name: &str) -> Cow<'_, str> {
    match name {
        "sec-ch-ua" | "sec-ch-ua-mobile" | "sec-ch-ua-platform" => Cow::Borrowed(name),
        "host" => Cow::Borrowed("Host"),
        "connection" => Cow::Borrowed("Connection"),
        "content-length" => Cow::Borrowed("Content-Length"),
        "content-type" => Cow::Borrowed("Content-Type"),
        "upgrade-insecure-requests" => Cow::Borrowed("Upgrade-Insecure-Requests"),
        "user-agent" => Cow::Borrowed("User-Agent"),
        "accept" => Cow::Borrowed("Accept"),
        "origin" => Cow::Borrowed("Origin"),
        "referer" => Cow::Borrowed("Referer"),
        "cookie" => Cow::Borrowed("Cookie"),
        "priority" => Cow::Borrowed("Priority"),
        "accept-encoding" => Cow::Borrowed("Accept-Encoding"),
        "accept-language" => Cow::Borrowed("Accept-Language"),
        "sec-fetch-site" => Cow::Borrowed("Sec-Fetch-Site"),
        "sec-fetch-mode" => Cow::Borrowed("Sec-Fetch-Mode"),
        "sec-fetch-dest" => Cow::Borrowed("Sec-Fetch-Dest"),
        "sec-fetch-user" => Cow::Borrowed("Sec-Fetch-User"),
        "sec-fetch-storage-access" => Cow::Borrowed("Sec-Fetch-Storage-Access"),
        "access-control-request-method" => Cow::Borrowed("Access-Control-Request-Method"),
        "access-control-request-headers" => Cow::Borrowed("Access-Control-Request-Headers"),
        "pragma" => Cow::Borrowed("Pragma"),
        "cache-control" => Cow::Borrowed("Cache-Control"),
        "upgrade" => Cow::Borrowed("Upgrade"),
        "sec-websocket-version" => Cow::Borrowed("Sec-WebSocket-Version"),
        "sec-websocket-key" => Cow::Borrowed("Sec-WebSocket-Key"),
        _ => Cow::Owned(title_case(name)),
    }
}

fn title_case(name: &str) -> String {
    let mut spelled = String::with_capacity(name.len());
    for word in name.split('-') {
        if !spelled.is_empty() {
            spelled.push('-');
        }
        let mut chars = word.chars();
        if let Some(first) = chars.next() {
            spelled.extend(first.to_uppercase());
            spelled.push_str(chars.as_str());
        }
    }
    spelled
}

/// `sec-fetch-site`: none for a request with no document (a first top-level
/// navigation). A first hop classifies document -> url: same-origin, or
/// same-site when the document shares the registrable domain per the public
/// suffix list (also the same host on another port), cross-site otherwise. A
/// redirected hop is the STRICTER of document -> url and previous_url -> url
/// (same-origin < same-site < cross-site), so a same-site redirect back to
/// the document reports same-site while one cross-site hop keeps every later
/// hop cross-site.
fn sec_fetch_site(request: &WireRequest<'_>) -> &'static str {
    let Some(document) = request.document else {
        return "none";
    };
    let site = site_between(document, request.url);
    match request.previous_url {
        Some(previous) => {
            let previous_site = site_between(previous, request.url);
            if site_rank(previous_site) > site_rank(site) {
                previous_site
            } else {
                site
            }
        }
        None => site,
    }
}

/// Whether `url` is cross-site to the top-level site of the page a request
/// belongs to, the fact `sec-fetch-storage-access` is decided against. The
/// top-level document is the one the sender knows from its frame tree;
/// without one the document the request belongs to stands in.
pub fn cross_site_to_top_level(
    top_level_document: Option<&Url>,
    document: Option<&Url>,
    url: &Url,
) -> bool {
    top_level_document
        .or(document)
        .is_some_and(|top| !same_site(top, url))
}

fn site_between(from: &Url, to: &Url) -> &'static str {
    if from.origin() == to.origin() {
        "same-origin"
    } else if same_site(from, to) {
        "same-site"
    } else {
        "cross-site"
    }
}

fn site_rank(site: &str) -> u8 {
    match site {
        "same-origin" => 1,
        "same-site" => 2,
        _ => 3,
    }
}

fn referer_header(request: &WireRequest<'_>) -> Option<String> {
    if request.origin_tainted {
        let document = request.document?;
        return Some(format!("{}/", document.origin().ascii_serialization()));
    }
    request_referrer(request.document, request.url)
}

/// `origin`: on CORS-mode requests whose method is neither GET nor HEAD,
/// which are not same-origin, or which a cross-origin redirect has tainted
/// (fetch/XHR and the preflight), on fonts, which are CORS-mode by
/// construction and carry it even when same-origin, and on navigations,
/// which carry it when their method is neither GET nor HEAD (a form POST
/// navigation; a GET navigation sends none). Absent on same-origin
/// GET/HEAD fetch/XHR and on no-cors subresources. A tainted request
/// serializes `null`, and so does a navigation from an https document to an
/// http target (the rule the plain transport has always applied).
fn origin_header(
    class: WireClass,
    mode: RequestMode,
    site: &str,
    url: &Url,
    document: Option<&Url>,
    method: &str,
    tainted: bool,
) -> Option<String> {
    let document = document?;
    if !matches!(document.scheme(), "http" | "https") {
        return None;
    }
    let safe_method = matches!(method, "GET" | "HEAD");
    let navigation = matches!(
        class,
        WireClass::TopLevelNavigation | WireClass::IframeNavigation
    );
    let present = match class {
        WireClass::Subresource(WireDestination::Font) => true,
        WireClass::ScriptFetch | WireClass::Preflight => {
            mode == RequestMode::Cors && (site != "same-origin" || !safe_method || tainted)
        }
        _ if navigation => mode == RequestMode::Navigate && !safe_method,
        _ => false,
    };
    present.then(|| {
        let downgraded = navigation && document.scheme() == "https" && url.scheme() == "http";
        if tainted || downgraded {
            "null".to_string()
        } else {
            document.origin().ascii_serialization()
        }
    })
}

/// Chromium's accept strings, not the upstream ones: the document accept
/// carries image/jxl and the image accept advertises avif and jxl even though
/// the renderer cannot decode them; the driver needs page presence, not
/// rendering.
const DOCUMENT_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7";
const IMAGE_ACCEPT: &str =
    "image/jxl,image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8";

fn accept(class: WireClass) -> &'static str {
    match class {
        WireClass::TopLevelNavigation | WireClass::IframeNavigation => DOCUMENT_ACCEPT,
        WireClass::Subresource(WireDestination::Style) => "text/css,*/*;q=0.1",
        WireClass::Subresource(WireDestination::Image) => IMAGE_ACCEPT,
        WireClass::Subresource(WireDestination::Script)
        | WireClass::Subresource(WireDestination::Font)
        | WireClass::ScriptFetch
        | WireClass::Preflight
        | WireClass::WebSocketHandshake => "*/*",
    }
}

/// Priority header by destination, as measured: top-level navigation and
/// iframe u=0, i; script fetch, XHR, the preflight and a `<script>` of the
/// parser u=1 (the preflight and the fetch with i); a `<link rel=stylesheet>`
/// of the parser u=0; `<img>` i; font u=0. HTTP/1.1 carries no priority
/// header at all. The values of a subresource depend on how the element was
/// inserted; the stand measures parser-written tags, script-inserted ones
/// are not measured.
fn priority(class: WireClass) -> Option<&'static str> {
    match class {
        WireClass::TopLevelNavigation | WireClass::IframeNavigation => Some("u=0, i"),
        WireClass::ScriptFetch | WireClass::Preflight => Some("u=1, i"),
        WireClass::Subresource(WireDestination::Script) => Some("u=1"),
        WireClass::Subresource(WireDestination::Style) => Some("u=0"),
        WireClass::Subresource(WireDestination::Image) => Some("i"),
        WireClass::Subresource(WireDestination::Font) => Some("u=0"),
        WireClass::WebSocketHandshake => None,
    }
}

fn destination(class: WireClass) -> &'static str {
    match class {
        WireClass::TopLevelNavigation => "document",
        WireClass::IframeNavigation => "iframe",
        WireClass::Subresource(WireDestination::Script) => "script",
        WireClass::Subresource(WireDestination::Style) => "style",
        WireClass::Subresource(WireDestination::Image) => "image",
        WireClass::Subresource(WireDestination::Font) => "font",
        WireClass::ScriptFetch | WireClass::Preflight | WireClass::WebSocketHandshake => "empty",
    }
}

/// The Host header value: the authority of the request URL, the port elided
/// when it is the scheme's default. `host_str` keeps the brackets on IPv6.
/// Owning this matters because the HTTP client appends `host` at the end
/// when it is missing, which would break the wire order.
fn host_header(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    let default = match url.scheme() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    };
    match url.port() {
        Some(port) if Some(port) != default => format!("{host}:{port}"),
        _ => host.to_string(),
    }
}

fn connection_value(class: WireClass) -> &'static str {
    if class == WireClass::WebSocketHandshake {
        "Upgrade"
    } else {
        "keep-alive"
    }
}

// Client hints are Chromium's measured values, not the upstream formula: real
// Chromium 159 sends two brands while the formula adds "Google Chrome". The
// measured table is keyed by the UA major; a major without a measurement
// keeps the upstream formula and the profile marks it through
// client_hints_measured, so the stand can report unmeasured majors.
const MEASURED_SEC_CH_UA: &[(usize, &str)] =
    &[(159, "\"Chromium\";v=\"159\", \"Not/A)Brand\";v=\"8\"")];

/// The UA major, parsed the way the upstream client-hints formula parses it
/// (default 145, the identity the stealth client ships).
fn ua_major(ua: &str) -> usize {
    ua.split("Chrome/")
        .nth(1)
        .and_then(|rest| rest.split('.').next())
        .and_then(|major| major.parse::<usize>().ok())
        .unwrap_or(145)
}

fn client_hints(ua: &str) -> (String, bool) {
    let major = ua_major(ua);
    if let Some((_, measured)) = MEASURED_SEC_CH_UA.iter().find(|(m, _)| *m == major) {
        return (measured.to_string(), true);
    }
    (chrome_client_hints(ua).0, false)
}

fn caller_supplied(caller: &[&str], name: &str) -> bool {
    caller
        .iter()
        .any(|supplied| supplied.eq_ignore_ascii_case(name))
}

/// Headers the profile places by rule (the jar cookie, the body's
/// content-length and the conditional origin, referer and storage-access
/// slots). They never route through the caller anchor, so a caller header
/// cannot duplicate them.
fn is_rule_slot(name: &str) -> bool {
    [
        "cookie",
        "content-length",
        "origin",
        "referer",
        "sec-fetch-storage-access",
    ]
    .iter()
    .any(|slot| slot.eq_ignore_ascii_case(name))
}

/// Headers the profile owns outright: a caller header of such a name is
/// ignored, it neither rides the caller anchor nor replaces the value.
fn owned_outright(name: &str) -> bool {
    name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("connection")
}

fn is_table_name(slots: &[Slot], name: &str) -> bool {
    slots.iter().any(|slot| match slot {
        H(owned) | Caller(owned) => owned.eq_ignore_ascii_case(name),
        ContentType => name.eq_ignore_ascii_case("content-type"),
        _ => false,
    })
}

fn lowered<'a>(name: &'a str) -> Cow<'a, str> {
    if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    }
}

/// The value of one profile-owned header name, for either view.
fn owned_value(
    name: &str,
    request: &WireRequest<'_>,
    site: &str,
    referer: &Option<String>,
    origin: &Option<String>,
    sec_ch_ua: &str,
    sec_ch_ua_platform: &str,
    sec_ch_ua_mobile: &str,
) -> Option<String> {
    match name {
        "host" => Some(host_header(request.url)),
        "connection" => Some(connection_value(request.class).to_string()),
        "user-agent" => Some(request.user_agent.to_string()),
        "sec-ch-ua" => Some(sec_ch_ua.to_string()),
        "sec-ch-ua-mobile" => Some(sec_ch_ua_mobile.to_string()),
        "sec-ch-ua-platform" => Some(sec_ch_ua_platform.to_string()),
        "accept" => Some(accept(request.class).to_string()),
        "accept-encoding" => Some("gzip, deflate, br, zstd".to_string()),
        "accept-language" => Some(request.accept_language.to_string()),
        "sec-fetch-site" => Some(site.to_string()),
        // Both navigation classes send navigate on the wire whatever the
        // Fetch-mode string the caller started from: a frame load routed
        // through op_fetch_url carries 'no-cors', and the golden rows of
        // navigate-top and navigate-iframe carry Sec-Fetch-Mode: navigate.
        "sec-fetch-mode" => Some(
            match request.class {
                WireClass::TopLevelNavigation | WireClass::IframeNavigation => "navigate",
                _ => request.mode.header_value(),
            }
            .to_string(),
        ),
        "sec-fetch-dest" => Some(destination(request.class).to_string()),
        "sec-fetch-user" => Some("?1".to_string()),
        "upgrade-insecure-requests" => Some("1".to_string()),
        "sec-fetch-storage-access" => Some("active".to_string()),
        "referer" => referer.clone(),
        "origin" => origin.clone(),
        "priority" => priority(request.class).map(str::to_string),
        "pragma" => Some("no-cache".to_string()),
        "cache-control" => Some("no-cache".to_string()),
        "upgrade" => Some("websocket".to_string()),
        "sec-websocket-version" => Some("13".to_string()),
        _ => None,
    }
}
