//! Apple's captive-portal probe (Go's `internal/captiveportal`): fetch the hotspot-detect page
//! over plain HTTP without following redirects and classify the answer as a clear link, a
//! captive portal, or a link behind a transparent proxy.
//!
//! The fetch is a [`Fetcher`], so classification runs offline against a recorded
//! [`Response`]; [`HttpFetcher`] is the real one, a minimal HTTP/1.1 GET over `std::net` (the
//! probe is plain HTTP), through the proxy `HTTP_PROXY` names, as Go's default client does.

mod http;

use std::time::Duration;

use serde::Serialize;
use spectra_base::clock::Clock;
use spectra_base::gojson;

pub use http::HttpFetcher;

/// Apple's captive-detection endpoint.
pub const PROBE_URL: &str = "http://captive.apple.com/hotspot-detect.html";

/// The exact body Apple serves for a clear link. A portal can embed the title fragment in its
/// own login page, so the whole trimmed body must match.
pub const SUCCESS_PAGE: &str = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";

/// Substrings of a `Server` header that point at a proxy or interception product (any case).
const PROXY_SERVER_MARKERS: &[&str] =
    &["squid", "proxy", "zscaler", "bluecoat", "blue coat", "forcepoint", "netskope", "mcafee", "fortigate", "fortiproxy"];

/// The subset of an HTTP response the classifier needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Response {
    pub status_code: i64,
    /// The `Location` header (redirects).
    pub location: String,
    /// The `Via` header (proxy chain).
    pub via: String,
    /// The `Server` header.
    pub server: String,
    /// The body, bounded by the fetcher.
    pub body: String,
    pub elapsed_ms: i64,
}

/// Performs the plain-HTTP probe GET without following redirects. `Err` is Go's error text.
pub trait Fetcher: Send + Sync {
    /// GETs `url`, giving up after `timeout`; `clock` times the request.
    fn fetch(&self, url: &str, timeout: Duration, clock: &dyn Clock) -> Result<Response, String>;
}

/// A recorded answer, whatever is asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixedFetcher(pub Result<Response, String>);

impl Fetcher for FixedFetcher {
    fn fetch(&self, _url: &str, _timeout: Duration, _clock: &dyn Clock) -> Result<Response, String> {
        self.0.clone()
    }
}

/// The captive-portal verdict for one probe.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ProbeResult {
    pub url: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub status_code: i64,
    pub portal: bool,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub proxied: bool,
    pub reason: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub location: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub via: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub server: String,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub elapsed_ms: i64,
    #[serde(skip_serializing_if = "gojson::is_empty")]
    pub error: String,
}

/// Go's `Probe`: the check through `fetch`, and its verdict.
pub fn probe(fetch: &dyn Fetcher, timeout: Duration, clock: &dyn Clock) -> ProbeResult {
    let mut res = ProbeResult { url: PROBE_URL.to_string(), ..ProbeResult::default() };
    let resp = match fetch.fetch(PROBE_URL, timeout, clock) {
        Ok(r) => r,
        Err(e) => {
            res.error = e;
            res.reason = "probe request failed — the link may be down or fully blocked".to_string();
            return res;
        }
    };
    (res.portal, res.proxied, res.reason) = classify(&resp);
    res.status_code = resp.status_code;
    res.location = resp.location;
    res.via = resp.via;
    res.server = resp.server;
    res.elapsed_ms = resp.elapsed_ms;
    res
}

/// Go's `classify`: whether the response shows a captive portal and/or a transparent proxy.
fn classify(resp: &Response) -> (bool, bool, String) {
    let proxied = !resp.via.is_empty() || server_looks_like_proxy(&resp.server);
    match resp.status_code {
        300..=399 => (true, proxied, format!("redirected to a portal login page: {}", or_none(&resp.location))),
        511 => (true, proxied, "511 Network Authentication Required — captive portal".to_string()),
        200 if is_success_page(&resp.body) => {
            if proxied {
                (false, true, format!("clear, but the response passed through a proxy ({})", proxy_detail(resp)))
            } else {
                (false, false, "clear — Apple success page returned, no captive portal".to_string())
            }
        }
        200 => (true, proxied, "200 OK but the body is not Apple's success page — a portal is likely serving its own page".to_string()),
        _ => (true, proxied, "unexpected status; treat the link as captive until it returns the success page".to_string()),
    }
}

fn is_success_page(body: &str) -> bool {
    body.trim() == SUCCESS_PAGE
}

fn server_looks_like_proxy(server: &str) -> bool {
    let s = server.to_lowercase();
    PROXY_SERVER_MARKERS.iter().any(|m| s.contains(m))
}

fn proxy_detail(resp: &Response) -> String {
    if resp.via.is_empty() { format!("Server: {}", resp.server) } else { format!("Via: {}", resp.via) }
}

fn or_none(s: &str) -> &str {
    if s.is_empty() { "(no Location header)" } else { s }
}

#[cfg(test)]
mod tests;
