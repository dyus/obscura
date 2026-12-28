//! The wire writer: turns a [`WireProfile`] into the one hook wreq offers at
//! head-write time, `wreq_proto::ext::OnPreserveHeaderCallback`. The sender
//! registers it per request (`on_preserve_header`); the protocol of the pooled
//! connection decides which half runs: the HTTP/1.1 writer of wreq-proto calls
//! [`OnPreserveHeaderCallback::call_visit`] and writes exactly what the hook
//! emits, the HTTP/2 writer strips the connection headers and then calls
//! [`OnPreserveHeaderCallback::call`].
//!
//! The hook is registered per request because wreq's `ConfigService`
//! overwrites it with the client-level order map whenever that map is
//! non-empty; the stealth client keeps its client-level map empty so this
//! per-request hook survives.

use wreq::header::{HeaderMap, HeaderName, HeaderValue};
use wreq_proto::ext::OnPreserveHeaderCallback;

use crate::wire_profile::h1_header_name;

/// Emits the request head in the profile's order. Owns both protocol views;
/// the values themselves live in the request's header map, which the sender
/// filled from `profile.values`, the caller headers and the jar cookie.
/// Cloneable so a sender that follows redirects can finalize a retry build
/// of the same hop with the same writer.
#[derive(Clone)]
pub(crate) struct WireHeaderWriter {
    /// The HTTP/1.1 head: `Host`, `Connection` first, then the class order in
    /// the measured letter case, caller names in the caller's spelling, no
    /// `priority`.
    order_h1: Vec<String>,
    /// The HTTP/2 order after the pseudo-headers, lowercase, `priority` kept.
    order_h2: Vec<String>,
}

impl WireHeaderWriter {
    pub(crate) fn new(order_h1: Vec<String>, order_h2: Vec<String>) -> Self {
        Self { order_h1, order_h2 }
    }
}

impl OnPreserveHeaderCallback for WireHeaderWriter {
    /// HTTP/2: drop `host` (the request travels as `:authority`), rebuild the
    /// map in the profile's order with all values of a name together, the
    /// headers outside the table (content-length and friends) after it.
    fn call(&self, headers: &mut HeaderMap) {
        headers.remove("host");
        let mut ordered = HeaderMap::with_capacity(headers.keys_len());
        for name in &self.order_h2 {
            let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) else {
                continue;
            };
            for value in headers.get_all(&header_name) {
                ordered.append(header_name.clone(), value.clone());
            }
            headers.remove(&header_name);
        }
        let mut prev_name: Option<HeaderName> = None;
        for (name, value) in headers.drain() {
            match (name, &prev_name) {
                (Some(name), _) => {
                    prev_name = Some(name.clone());
                    ordered.insert(name, value);
                }
                (None, Some(prev_name)) => {
                    ordered.append(prev_name.clone(), value);
                }
                (None, None) => {}
            }
        }
        std::mem::swap(headers, &mut ordered);
    }

    /// HTTP/1.1: emit the profile's head exactly, then every header the table
    /// does not name (content-length and friends) in map order. Never
    /// `priority`: Chromium sends none on HTTP/1.1. The names carry the
    /// spelling of the order list; values of one name are all emitted, in map
    /// order.
    fn call_visit(
        &self,
        headers: &mut HeaderMap,
        dst: &mut dyn FnMut(&dyn AsRef<[u8]>, &HeaderValue),
    ) {
        for name in &self.order_h1 {
            let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) else {
                continue;
            };
            for value in headers.get_all(&header_name) {
                dst(name, value);
            }
            headers.remove(&header_name);
        }
        let mut prev_name: Option<HeaderName> = None;
        for (name, value) in headers.drain() {
            match (name, &prev_name) {
                (Some(name), _) => {
                    if name != "priority" {
                        let spelled = h1_header_name(name.as_str()).into_owned();
                        dst(&spelled, &value);
                    }
                    prev_name = Some(name);
                }
                (None, Some(prev_name)) => {
                    if *prev_name != "priority" {
                        let spelled = h1_header_name(prev_name.as_str()).into_owned();
                        dst(&spelled, &value);
                    }
                }
                (None, None) => {}
            }
        }
    }
}

#[cfg(all(test, feature = "stealth"))]
mod tests {
    use super::*;

    fn header_map(entries: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in entries {
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    fn emitted_h1(writer: &WireHeaderWriter, entries: &[(&str, &str)]) -> Vec<String> {
        let mut headers = header_map(entries);
        let mut lines = Vec::new();
        writer.call_visit(&mut headers, &mut |name, value| {
            lines.push(format!(
                "{}: {}",
                String::from_utf8_lossy(name.as_ref()),
                String::from_utf8_lossy(value.as_bytes())
            ));
        });
        lines
    }

    // The wire facts of a cross-site credentialed script fetch, in map order
    // the way the sender would insert them (order is irrelevant, the writer
    // sorts): profile values, the caller header, the jar cookie and the
    // content-length the HTTP/1.1 writer of wreq-proto adds before the hook
    // runs.
    const SCRIPT_FETCH_ENTRIES: &[(&str, &str)] = &[
        ("content-length", "0"),
        ("host", "127.0.0.1:1"),
        ("connection", "keep-alive"),
        ("sec-ch-ua-platform", "\"Linux\""),
        ("priority", "u=1, i"),
        ("user-agent", "UA/1"),
        ("sec-ch-ua", "\"Chromium\";v=\"159\""),
        ("sec-ch-ua-mobile", "?0"),
        ("accept", "*/*"),
        ("origin", "https://page.example"),
        ("sec-fetch-site", "cross-site"),
        ("sec-fetch-mode", "cors"),
        ("sec-fetch-dest", "empty"),
        ("sec-fetch-storage-access", "active"),
        ("referer", "https://page.example/"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        ("accept-language", "en-US,en;q=0.9"),
        ("cookie", "session=1"),
        ("x-requested-with", "XMLHttpRequest"),
    ];

    fn script_fetch_writer() -> WireHeaderWriter {
        // order_h1 / order_h2 of WireClass::ScriptFetch with storage access,
        // a cookie and one caller header at the measured anchor.
        WireHeaderWriter::new(
            [
                "Host",
                "Connection",
                "sec-ch-ua-platform",
                "X-Requested-With",
                "User-Agent",
                "sec-ch-ua",
                "sec-ch-ua-mobile",
                "Accept",
                "Origin",
                "Sec-Fetch-Site",
                "Sec-Fetch-Mode",
                "Sec-Fetch-Dest",
                "Sec-Fetch-Storage-Access",
                "Referer",
                "Accept-Encoding",
                "Accept-Language",
                "Cookie",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
            [
                "sec-ch-ua-platform",
                "x-requested-with",
                "user-agent",
                "sec-ch-ua",
                "sec-ch-ua-mobile",
                "accept",
                "origin",
                "sec-fetch-site",
                "sec-fetch-mode",
                "sec-fetch-dest",
                "sec-fetch-storage-access",
                "referer",
                "accept-encoding",
                "accept-language",
                "cookie",
                "priority",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
        )
    }

    #[test]
    fn http1_visit_emits_the_profile_order_and_hides_priority() {
        let lines = emitted_h1(&script_fetch_writer(), SCRIPT_FETCH_ENTRIES);
        assert_eq!(
            lines,
            [
                "Host: 127.0.0.1:1",
                "Connection: keep-alive",
                "sec-ch-ua-platform: \"Linux\"",
                "X-Requested-With: XMLHttpRequest",
                "User-Agent: UA/1",
                "sec-ch-ua: \"Chromium\";v=\"159\"",
                "sec-ch-ua-mobile: ?0",
                "Accept: */*",
                "Origin: https://page.example",
                "Sec-Fetch-Site: cross-site",
                "Sec-Fetch-Mode: cors",
                "Sec-Fetch-Dest: empty",
                "Sec-Fetch-Storage-Access: active",
                "Referer: https://page.example/",
                "Accept-Encoding: gzip, deflate, br, zstd",
                "Accept-Language: en-US,en;q=0.9",
                "Cookie: session=1",
                "Content-Length: 0",
            ]
        );
    }

    #[test]
    fn http1_visit_emits_every_value_of_a_multi_valued_name_in_map_order() {
        let entries = [
            ("content-type", "application/json"),
            ("x-marker", "first"),
            ("user-agent", "UA/1"),
            ("x-marker", "second"),
        ];
        let writer = WireHeaderWriter::new(
            ["User-Agent"].into_iter().map(str::to_string).collect(),
            Vec::new(),
        );
        let lines = emitted_h1(&writer, &entries);
        assert_eq!(
            lines,
            [
                "User-Agent: UA/1",
                "Content-Type: application/json",
                "X-Marker: first",
                "X-Marker: second",
            ]
        );
    }

    #[test]
    fn http2_call_drops_host_and_reorders_but_keeps_priority() {
        let mut headers = header_map(&[
            ("host", "127.0.0.1:1"),
            ("connection", "keep-alive"),
            ("content-length", "0"),
            ("sec-ch-ua-platform", "\"Linux\""),
            ("priority", "u=1, i"),
            ("user-agent", "UA/1"),
        ]);
        // The HTTP/2 writer of wreq-proto strips the connection headers before
        // the hook runs; the sender's `connection` never reaches here.
        headers.remove("connection");
        script_fetch_writer().call(&mut headers);
        let order: Vec<&str> = headers.keys().map(|name| name.as_str()).collect();
        assert_eq!(
            order,
            [
                "sec-ch-ua-platform",
                "user-agent",
                "priority",
                "content-length",
            ]
        );
        assert!(!headers.contains_key("host"));
        assert_eq!(headers.get("priority").unwrap(), "u=1, i");
    }
}
