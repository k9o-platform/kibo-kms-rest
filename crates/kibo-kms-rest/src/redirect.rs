//! Which redirects a KMS call follows.
//!
//! Every KMS call carries a credential in a header. When an HTTP client follows a redirect it
//! re-sends the request to the `Location` target, and for 307 and 308 it keeps the method and
//! the body (RFC 9110, sections 15.4.8 and 15.4.9). reqwest drops `Authorization` and `Cookie`
//! when the host or port changes, but keeps every other header, so `X-Vault-Token` and
//! `X-Amz-Security-Token` travel with the redirect.
//!
//! - **KMS and Transit calls follow at most [`MAX_KMS_REDIRECTS`] redirects, and never one to
//!   plain `http` unless the target host is loopback.** Loopback is `localhost`, 127.0.0.0/8 or
//!   `::1`, read from the parsed URL's host, never from the raw string, so
//!   `http://127.0.0.1.example.net` is not loopback. A redirect to another `https` host is
//!   followed with its headers and body: a Vault standby answers 307 with the active node's
//!   address, and the request has to reach it there.
//! - **The configured address follows the same scheme rule:** a provider built with a plain
//!   `http` address off loopback is refused at its first call, before any credential is
//!   attached.
//! - **In wasm the same rules hold per hop.** reqwest's `fetch` backend has no redirect
//!   setting, so KMS calls go through the host's `fetch` with `redirect: "manual"` and the crate
//!   follows each redirect itself, with the method, body and headers reqwest sends natively
//!   (see [`follow_redirect`]). A browser answers `manual` with an opaque-redirect response
//!   that hides `Location`; it is refused, so in a browser a KMS redirect fails instead of
//!   being followed.
//! - **React Native's `fetch` ignores `redirect`** and follows redirects itself: there the
//!   per-hop rules and the hop limit don't apply. A reply that was redirected and ended on
//!   plain `http` off loopback is still refused unread ([`redirected_reply_allowed`]), but the
//!   request, credential included, has by then been sent to every hop. The OS cleartext
//!   blocks (App Transport Security on iOS, the cleartext traffic policy on Android) stop plain
//!   `http` there unless the app opts out.
//! - **The token exchange follows no redirect at all**, on any target; see
//!   [`crate::federation`].

// The KMS client is compiled only with a provider; the checks themselves always are, so
// their tests run in every build.
#![cfg_attr(
    not(any(
        feature = "kms-aws",
        feature = "kms-gcp",
        feature = "kms-azure",
        feature = "kms-vault"
    )),
    allow(dead_code)
)]

use std::net::{Ipv4Addr, Ipv6Addr};

use reqwest::Url;

/// The most redirects one KMS or Transit call follows.
pub(crate) const MAX_KMS_REDIRECTS: usize = 3;

/// Why a KMS redirect was refused. The text carries no URL, so no credential or path leaks
/// through an error message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RedirectRefusal {
    /// More than [`MAX_KMS_REDIRECTS`] redirects.
    TooMany,
    /// A target that is not `https`, nor `http` on a loopback host.
    InsecureScheme,
}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
impl RedirectRefusal {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::TooMany => "more than 3 redirects",
            Self::InsecureScheme => "a redirect to plain http on a non-loopback host",
        }
    }
}

/// Whether the URL's parsed host is loopback: `localhost`, an address in 127.0.0.0/8, or `::1`.
pub(crate) fn is_loopback(url: &Url) -> bool {
    match url.host_str() {
        None => false,
        Some("localhost") => true,
        Some(host) => match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(v6) => v6.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback()),
            None => host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback()),
        },
    }
}

/// `https` anywhere, or `http` on a loopback host. Anything else is refused.
pub(crate) fn scheme_allowed(url: &Url) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => is_loopback(url),
        _ => false,
    }
}

/// The decision for one redirect of a KMS call: `next` is its target and `hop` counts it,
/// the first redirect being 1.
pub(crate) fn check_kms_redirect(next: &Url, hop: usize) -> Result<(), RedirectRefusal> {
    if hop > MAX_KMS_REDIRECTS {
        return Err(RedirectRefusal::TooMany);
    }
    if !scheme_allowed(next) {
        return Err(RedirectRefusal::InsecureScheme);
    }
    Ok(())
}

/// Whether a reply is one to read: it was not redirected (its final URL is the one asked
/// for, or the host reports none), or it ended on an allowed scheme. The configured address
/// itself is checked before the request, not here.
pub(crate) fn redirected_reply_allowed(requested: &str, final_url: &str) -> bool {
    if final_url.is_empty() {
        return true;
    }
    let Ok(landed) = Url::parse(final_url) else {
        return false;
    };
    Url::parse(requested).is_ok_and(|asked| asked == landed) || scheme_allowed(&landed)
}

/// [`redirected_reply_allowed`] for a reqwest reply. On native builds the redirect policy has
/// already refused every case this catches.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn landed_on_allowed_scheme(requested: &str, response: &reqwest::Response) -> bool {
    redirected_reply_allowed(requested, response.url().as_str())
}

// Used by the wasm transport, which follows redirects itself; tested on every target.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
/// What one hop's reply asks for, when the crate follows redirects itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HopOutcome {
    /// Read this reply.
    Final,
    /// A 301, 302, 303, 307 or 308 with a `Location`: a redirect to judge and maybe follow.
    Follow,
    /// An opaque-redirect reply (type `opaqueredirect`, status 0): the host hid `Location`, so
    /// there is nothing to judge or follow.
    Refuse,
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
/// Classify one hop's reply. A 3xx without `Location`, or one that is not a redirect (300,
/// 304), is the final reply, as reqwest treats it.
pub(crate) fn hop_outcome(opaque_redirect: bool, status: u16, has_location: bool) -> HopOutcome {
    if opaque_redirect || status == 0 {
        HopOutcome::Refuse
    } else if matches!(status, 301 | 302 | 303 | 307 | 308) && has_location {
        HopOutcome::Follow
    } else {
        HopOutcome::Final
    }
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
/// Headers dropped when a redirect leaves the host or port, as reqwest drops them.
const CROSS_HOST_DROPPED: &[&str] = &[
    "authorization",
    "cookie",
    "cookie2",
    "proxy-authorization",
    "www-authenticate",
];

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
/// Headers that describe a body, dropped with it.
const PAYLOAD_HEADERS: &[&str] = &[
    "content-type",
    "content-length",
    "content-encoding",
    "transfer-encoding",
];

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
/// The next request after a followed redirect.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AfterRedirect {
    pub(crate) method: String,
    pub(crate) keep_body: bool,
    pub(crate) drop_headers: Vec<&'static str>,
}

#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
/// The method, body and headers of the request a redirect leads to, as reqwest sends it on
/// native builds: 307 and 308 keep the method and body (RFC 9110, sections 15.4.8 and
/// 15.4.9); 301 and 302 turn a POST into a GET without a body (RFC 9110, sections 15.4.2 and
/// 15.4.3); 303 turns anything but HEAD into a GET, and drops the body (RFC 9110, section
/// 15.4.4). Leaving the host or port drops [`CROSS_HOST_DROPPED`]; every other header,
/// `X-Vault-Token` included, goes on.
pub(crate) fn follow_redirect(
    status: u16,
    method: &str,
    previous: &Url,
    next: &Url,
) -> AfterRedirect {
    let (method, keep_body) = match status {
        301 | 302 if method.eq_ignore_ascii_case("POST") => ("GET".to_owned(), false),
        303 if method.eq_ignore_ascii_case("HEAD") => ("HEAD".to_owned(), false),
        303 => ("GET".to_owned(), false),
        _ => (method.to_owned(), true),
    };
    let mut drop_headers = Vec::new();
    if !keep_body {
        drop_headers.extend_from_slice(PAYLOAD_HEADERS);
    }
    if previous.host_str() != next.host_str()
        || previous.port_or_known_default() != next.port_or_known_default()
    {
        drop_headers.extend_from_slice(CROSS_HOST_DROPPED);
    }
    AfterRedirect {
        method,
        keep_body,
        drop_headers,
    }
}

/// The redirect policy every KMS and Transit client is built with.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn kms_redirect_policy() -> reqwest::redirect::Policy {
    // reqwest lists the URLs already requested, the original included, so at the first
    // redirect the list holds one.
    reqwest::redirect::Policy::custom(|attempt| {
        match check_kms_redirect(attempt.url(), attempt.previous().len()) {
            Ok(()) => attempt.follow(),
            Err(refusal) => attempt.error(refusal.message()),
        }
    })
}

// ---------------------------------------------------------------------------
// The token exchange: no redirect, on any target.
// ---------------------------------------------------------------------------

/// Why an exchange round-trip returned no reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExchangeFailure {
    /// The request never completed. In wasm a redirect refused by `fetch` lands here too:
    /// `fetch` rejects it with the same `TypeError` as a network failure.
    Transport,
    /// The reply was, or followed, a redirect.
    Redirected,
    /// A success reply whose body could not be read.
    Body,
}

/// The detail for a redirected exchange, shared by every provider.
pub(crate) const EXCHANGE_REDIRECT_REFUSED: &str =
    "the token endpoint answered with a redirect, and redirects are refused";

impl ExchangeFailure {
    /// The fixed, non-secret detail for this failure, given the provider's own wording for a
    /// transport failure and an unreadable body.
    pub(crate) const fn detail(self, transport: &'static str, body: &'static str) -> &'static str {
        match self {
            Self::Transport => transport,
            Self::Redirected => EXCHANGE_REDIRECT_REFUSED,
            Self::Body => body,
        }
    }
}

/// The status and body of one exchange reply. The body holds the issued credential, so it is
/// wiped on drop.
pub(crate) struct ExchangeReply {
    pub(crate) status: u16,
    pub(crate) body: zeroize::Zeroizing<Vec<u8>>,
}

impl ExchangeReply {
    pub(crate) fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Whether an exchange reply shows a redirect, from what any `fetch` host or HTTP client
/// reports: a 3xx status; status 0 (an opaque-redirect response, which is what `fetch` returns
/// for `redirect: "manual"`); a response of type `opaqueredirect`; `redirected` set; or a final
/// URL that is not the one requested. A host that reports no final URL passes an empty string.
pub(crate) fn exchange_redirect_evident(
    status: u16,
    opaque_redirect: bool,
    redirected: bool,
    final_url: &str,
    requested_url: &str,
) -> bool {
    status == 0
        || (300..400).contains(&status)
        || opaque_redirect
        || redirected
        || (!final_url.is_empty() && final_url != requested_url)
}

/// Send one token-exchange request, following no redirect.
///
/// The client the caller passes is expected to refuse redirects itself (the FFI builds it with
/// `redirect::Policy::none()`); a reply that still shows one is refused here and its body
/// never read, so no credential minted after a redirect is used.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn exchange_send(
    client: &reqwest::Client,
    request: reqwest::RequestBuilder,
) -> Result<ExchangeReply, ExchangeFailure> {
    let request = request.build().map_err(|_| ExchangeFailure::Transport)?;
    let requested = request.url().as_str().to_owned();
    let response = client
        .execute(request)
        .await
        .map_err(|_| ExchangeFailure::Transport)?;
    let status = response.status().as_u16();
    if exchange_redirect_evident(status, false, false, response.url().as_str(), &requested) {
        return Err(ExchangeFailure::Redirected);
    }
    match response.bytes().await {
        Ok(bytes) => Ok(ExchangeReply {
            status,
            body: zeroize::Zeroizing::new(bytes.to_vec()),
        }),
        Err(_) if (200..300).contains(&status) => Err(ExchangeFailure::Body),
        Err(_) => Ok(ExchangeReply {
            status,
            body: zeroize::Zeroizing::new(Vec::new()),
        }),
    }
}

/// The `fetch` init for one exchange request: its method, headers and body, and
/// `redirect: "error"`, so `fetch` rejects a redirect instead of re-sending the token to its
/// target (Fetch Standard, "HTTP-redirect fetch", step for request's redirect mode "error").
/// reqwest's `fetch` backend has no redirect setting, which is why the exchange makes this one
/// call with `web_sys` directly.
#[cfg(target_arch = "wasm32")]
pub(crate) fn exchange_request_init(
    request: &reqwest::Request,
) -> Result<web_sys::RequestInit, wasm_bindgen::JsValue> {
    let init = web_sys::RequestInit::new();
    init.set_method(request.method().as_str());
    let headers = web_sys::Headers::new()?;
    for (name, value) in request.headers() {
        let value = value
            .to_str()
            .map_err(|_| wasm_bindgen::JsValue::from_str("a header value is not visible ASCII"))?;
        headers.append(name.as_str(), value)?;
    }
    init.set_headers(&headers);
    if let Some(bytes) = request.body().and_then(reqwest::Body::as_bytes) {
        init.set_body(&js_sys::Uint8Array::from(bytes));
    }
    init.set_redirect(web_sys::RequestRedirect::Error);
    Ok(init)
}

/// Send one token-exchange request with the host's `fetch`, refusing any redirect.
///
/// `fetch` is read from the global object, so this runs in a browser window, a worker, Node
/// and React Native alike. A host whose `fetch` ignores `redirect: "error"` and follows anyway
/// is caught by [`exchange_redirect_evident`] and its reply is never read; the token has then
/// already reached the redirect's target, which no check after the fact can undo.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn exchange_send(
    _client: &reqwest::Client,
    request: reqwest::RequestBuilder,
) -> Result<ExchangeReply, ExchangeFailure> {
    use wasm_bindgen::JsCast;

    let request = request.build().map_err(|_| ExchangeFailure::Transport)?;
    let requested = request.url().as_str().to_owned();
    let init = exchange_request_init(&request).map_err(|_| ExchangeFailure::Transport)?;
    let js_request = web_sys::Request::new_with_str_and_init(&requested, &init)
        .map_err(|_| ExchangeFailure::Transport)?;
    let global = js_sys::global();
    let fetch: js_sys::Function = js_sys::Reflect::get(&global, &"fetch".into())
        .ok()
        .and_then(|f| f.dyn_into().ok())
        .ok_or(ExchangeFailure::Transport)?;
    let promise: js_sys::Promise = fetch
        .call1(&global, &js_request)
        .ok()
        .and_then(|p| p.dyn_into().ok())
        .ok_or(ExchangeFailure::Transport)?;
    let response: web_sys::Response = wasm_bindgen_futures::JsFuture::from(promise)
        .await
        .ok()
        .and_then(|r| r.dyn_into().ok())
        .ok_or(ExchangeFailure::Transport)?;
    let status = response.status();
    if exchange_redirect_evident(
        status,
        response.type_() == web_sys::ResponseType::Opaqueredirect,
        response.redirected(),
        &response.url(),
        &requested,
    ) {
        return Err(ExchangeFailure::Redirected);
    }
    let body = match response.array_buffer() {
        Ok(promise) => wasm_bindgen_futures::JsFuture::from(promise)
            .await
            .ok()
            .map(|buf| js_sys::Uint8Array::new(&buf).to_vec()),
        Err(_) => None,
    };
    match body {
        Some(bytes) => Ok(ExchangeReply {
            status,
            body: zeroize::Zeroizing::new(bytes),
        }),
        None if (200..300).contains(&status) => Err(ExchangeFailure::Body),
        None => Ok(ExchangeReply {
            status,
            body: zeroize::Zeroizing::new(Vec::new()),
        }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn loopback_is_read_from_the_parsed_host() {
        for yes in [
            "http://localhost/",
            "http://LOCALHOST:8200/",
            "http://127.0.0.1:8200/",
            "http://127.1.2.3/",
            "http://127.255.255.254/",
            // The URL parser normalises these IPv4 spellings to 127.0.0.1.
            "http://127.1/",
            "http://2130706433/",
            "http://0x7f.0.0.1/",
            "http://[::1]:8200/",
            "http://[0:0:0:0:0:0:0:1]/",
        ] {
            assert!(is_loopback(&url(yes)), "{yes}");
        }
        for no in [
            "http://127.0.0.1.example.net/",
            "http://localhost.example.net/",
            "http://example.net/127.0.0.1",
            "http://user@example.net/",
            "http://128.0.0.1/",
            "http://126.255.255.255/",
            "http://0.0.0.0/",
            "http://10.0.0.1/",
            "http://[::2]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::]/",
            "http://vault.example.net/",
        ] {
            assert!(!is_loopback(&url(no)), "{no}");
        }
    }

    /// Every combination of scheme, host and hop count, against the rule written out.
    #[test]
    fn the_redirect_decision_over_scheme_host_and_hop_count() {
        let hosts = [
            ("localhost", true),
            ("127.0.0.1", true),
            ("127.9.9.9", true),
            ("[::1]", true),
            ("127.0.0.1.example.net", false),
            ("vault.example.net", false),
            ("10.1.2.3", false),
            ("[::2]", false),
        ];
        for scheme in ["https", "http", "ftp", "ws"] {
            for (host, loopback) in hosts {
                for hop in 0..=6 {
                    let next = url(&format!("{scheme}://{host}:8200/v1/transit/encrypt/k"));
                    let expected = if hop > 3 {
                        Err(RedirectRefusal::TooMany)
                    } else if scheme == "https" || (scheme == "http" && loopback) {
                        Ok(())
                    } else {
                        Err(RedirectRefusal::InsecureScheme)
                    };
                    assert_eq!(
                        check_kms_redirect(&next, hop),
                        expected,
                        "{scheme}://{host} hop {hop}"
                    );
                }
            }
        }
    }

    #[test]
    fn hop_outcomes() {
        // A browser's answer to `redirect: "manual"`: nothing to judge, so refused.
        assert_eq!(hop_outcome(true, 0, false), HopOutcome::Refuse);
        assert_eq!(hop_outcome(true, 307, true), HopOutcome::Refuse);
        assert_eq!(hop_outcome(false, 0, false), HopOutcome::Refuse);
        for status in [301, 302, 303, 307, 308] {
            assert_eq!(
                hop_outcome(false, status, true),
                HopOutcome::Follow,
                "{status}"
            );
            assert_eq!(
                hop_outcome(false, status, false),
                HopOutcome::Final,
                "{status}"
            );
        }
        for status in [200, 204, 300, 304, 400, 403, 500] {
            assert_eq!(
                hop_outcome(false, status, true),
                HopOutcome::Final,
                "{status}"
            );
        }
    }

    #[test]
    fn the_request_after_a_redirect_matches_native_reqwest() {
        let a = url("https://vault-a.example.net:8200/v1/transit/encrypt/k");
        let a2 = url("https://vault-a.example.net:8200/other");
        let b = url("https://vault-b.example.net:8200/v1/transit/encrypt/k");
        let b_port = url("https://vault-a.example.net:8201/v1/transit/encrypt/k");
        for status in [307, 308] {
            let same = follow_redirect(status, "POST", &a, &a2);
            assert_eq!(
                same,
                AfterRedirect {
                    method: "POST".to_owned(),
                    keep_body: true,
                    drop_headers: vec![],
                }
            );
            for next in [&b, &b_port] {
                let cross = follow_redirect(status, "POST", &a, next);
                assert_eq!(cross.method, "POST");
                assert!(cross.keep_body);
                assert_eq!(cross.drop_headers, CROSS_HOST_DROPPED);
                assert!(!cross.drop_headers.contains(&"x-vault-token"));
                assert!(!cross.drop_headers.contains(&"x-amz-security-token"));
            }
        }
        for status in [301, 302] {
            let post = follow_redirect(status, "POST", &a, &a2);
            assert_eq!((post.method.as_str(), post.keep_body), ("GET", false));
            assert_eq!(post.drop_headers, PAYLOAD_HEADERS);
            let put = follow_redirect(status, "PUT", &a, &a2);
            assert_eq!((put.method.as_str(), put.keep_body), ("PUT", true));
        }
        let see_other = follow_redirect(303, "POST", &a, &b);
        assert_eq!(
            (see_other.method.as_str(), see_other.keep_body),
            ("GET", false)
        );
        assert_eq!(
            see_other.drop_headers,
            [PAYLOAD_HEADERS, CROSS_HOST_DROPPED].concat()
        );
        let head = follow_redirect(303, "HEAD", &a, &a2);
        assert_eq!((head.method.as_str(), head.keep_body), ("HEAD", false));
    }

    #[test]
    fn a_redirected_reply_is_read_only_on_an_allowed_scheme() {
        let asked = "https://vault.example.net/v1/transit/encrypt/k";
        assert!(redirected_reply_allowed(asked, asked));
        assert!(redirected_reply_allowed(asked, ""));
        assert!(redirected_reply_allowed(
            asked,
            "https://other.example.net/x"
        ));
        assert!(redirected_reply_allowed(asked, "http://127.0.0.1:8200/x"));
        assert!(!redirected_reply_allowed(
            asked,
            "http://other.example.net/x"
        ));
        assert!(!redirected_reply_allowed(
            asked,
            "http://127.0.0.1.example.net/x"
        ));
        assert!(!redirected_reply_allowed(asked, "not a url"));
        // The configured address is judged before the request, not here.
        let plain = "http://vault.example.net/v1/transit/encrypt/k";
        assert!(redirected_reply_allowed(plain, plain));
    }

    #[test]
    fn refusal_messages_carry_no_url() {
        for r in [RedirectRefusal::TooMany, RedirectRefusal::InsecureScheme] {
            assert!(!r.message().contains("://"), "{}", r.message());
        }
    }
    #[test]
    fn an_exchange_reply_that_shows_any_redirect_is_refused() {
        let asked = "https://vault.example.net/v1/auth/jwt/login";
        // A plain success at the requested URL is the one reply that is read.
        assert!(!exchange_redirect_evident(200, false, false, asked, asked));
        assert!(!exchange_redirect_evident(403, false, false, asked, asked));
        // A host that reports no final URL is judged on the rest.
        assert!(!exchange_redirect_evident(200, false, false, "", asked));
        for status in [0, 300, 301, 302, 303, 304, 307, 308, 399] {
            assert!(
                exchange_redirect_evident(status, false, false, asked, asked),
                "{status}"
            );
        }
        // `fetch` with `redirect: "manual"`: type opaqueredirect, status 0.
        assert!(exchange_redirect_evident(0, true, false, asked, asked));
        assert!(exchange_redirect_evident(200, true, false, asked, asked));
        // A host that followed anyway.
        assert!(exchange_redirect_evident(200, false, true, asked, asked));
        assert!(exchange_redirect_evident(
            200,
            false,
            false,
            "https://elsewhere.example.net/v1/auth/jwt/login",
            asked
        ));
    }

    #[test]
    fn exchange_failures_name_the_redirect() {
        assert_eq!(
            ExchangeFailure::Redirected.detail("t", "b"),
            EXCHANGE_REDIRECT_REFUSED
        );
        assert_eq!(ExchangeFailure::Transport.detail("t", "b"), "t");
        assert_eq!(ExchangeFailure::Body.detail("t", "b"), "b");
    }
}

/// The KMS client's redirect policy, end to end over local servers: Transit calls through
/// [`crate::provider::vault::VaultTransitRest`], and the `https` cases through the same client
/// builder with a test certificate accepted.
#[cfg(all(test, feature = "kms-vault", not(target_arch = "wasm32")))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod kms_client_tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    use super::landed_on_allowed_scheme;
    use crate::auth::FederatedToken;
    use crate::provider::vault::VaultTransitRest;
    use crate::provider::{AadContext, AttestationTier, KmsRestProvider};
    use crate::strategy::Strategy;

    const VAULT_TOKEN: &str = "hvs.transit-token-under-test";
    const ENCRYPTED: &str = r#"{"data":{"ciphertext":"vault:v1:Y2lwaGVy"}}"#;

    fn aad() -> AadContext {
        AadContext {
            version: 1,
            strategy: Strategy::LocalEnvelope,
            attestation_tier: AttestationTier::Software,
            encryption_context: vec![],
            project_id: None,
        }
    }

    fn token() -> FederatedToken {
        FederatedToken::new(VAULT_TOKEN.to_owned(), u64::MAX)
    }

    /// Read one HTTP/1.1 request, head and `Content-Length` body.
    fn read_request(stream: &mut impl Read) -> String {
        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            seen.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&seen);
            if let Some(end) = text.find("\r\n\r\n") {
                let length = text[..end]
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if seen.len() >= end + 4 + length {
                    break;
                }
            }
            if n == 0 {
                break;
            }
        }
        String::from_utf8_lossy(&seen).into_owned()
    }

    fn redirect_to(location: &str) -> String {
        format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    }

    fn ok_json(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// A plain-http server on loopback: answers every request with `response` and reports each
    /// request it read.
    fn http_server(response: String) -> (u16, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let request = read_request(&mut stream);
                let _ = stream.write_all(response.as_bytes());
                let _ = tx.send(request);
            }
        });
        (port, rx)
    }

    /// The same over TLS, on a throwaway certificate for `localhost` and 127.0.0.1.
    fn https_server(response: String) -> (u16, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let cert = rcgen::generate_simple_self_signed(vec![
            "localhost".to_owned(),
            "127.0.0.1".to_owned(),
        ])
        .unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .unwrap(),
        );
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(tcp) = stream else { return };
                let conn = rustls::ServerConnection::new(Arc::clone(&config)).unwrap();
                let mut tls = rustls::StreamOwned::<_, TcpStream>::new(conn, tcp);
                let request = read_request(&mut tls);
                let _ = tls.write_all(response.as_bytes());
                tls.conn.send_close_notify();
                let _ = tls.flush();
                let _ = tx.send(request);
            }
        });
        (port, rx)
    }

    /// The KMS client builder, with the test certificate accepted and plain-http requests sent
    /// to `proxy`, which stands in for every non-loopback http host.
    fn kms_client_via(proxy: u16) -> reqwest::Client {
        crate::provider::kms_client_builder()
            .danger_accept_invalid_certs(true)
            .proxy(reqwest::Proxy::http(format!("http://127.0.0.1:{proxy}")).unwrap())
            .build()
            .unwrap()
    }

    async fn post_with_token(client: &reqwest::Client, url: &str) -> Result<String, String> {
        let resp = client
            .post(url)
            .header("x-vault-token", VAULT_TOKEN)
            .body(r#"{"plaintext":"ZGVr"}"#)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| format!("redirect={} {e}", e.is_redirect()))?;
        Ok(resp.text().await.unwrap())
    }

    fn nothing_arrives(rx: &mpsc::Receiver<String>) -> bool {
        rx.recv_timeout(Duration::from_millis(300)).is_err()
    }

    /// An `https` KMS that redirects to plain `http` on another host: the redirect is refused
    /// and the token never reaches that host.
    #[tokio::test]
    async fn an_https_to_http_redirect_off_loopback_is_refused() {
        let (proxy, reached) = http_server(ok_json(ENCRYPTED));
        for target in [
            "http://vault-standby.example.net:8200/v1/transit/encrypt/k",
            // Starts like a loopback address; the parsed host is a DNS name.
            "http://127.0.0.1.example.net/v1/transit/encrypt/k",
            "http://localhost.example.net/v1/transit/encrypt/k",
        ] {
            let (port, first) = https_server(redirect_to(target));
            let outcome = post_with_token(
                &kms_client_via(proxy),
                &format!("https://127.0.0.1:{port}/v1/transit/encrypt/k"),
            )
            .await;
            let e = outcome.expect_err(target);
            assert!(e.starts_with("redirect=true"), "{target}: {e}");
            assert!(
                first.recv().unwrap().contains(VAULT_TOKEN),
                "the https leg ran"
            );
            assert!(nothing_arrives(&reached), "the token reached {target}");
        }
    }

    /// The same downgrade from a loopback-http origin, through the Transit provider itself.
    #[tokio::test]
    async fn a_transit_call_refuses_an_http_redirect_off_loopback() {
        let (port, _first) = http_server(redirect_to(
            "http://127.0.0.1.example.net/v1/transit/encrypt/k",
        ));
        let provider = VaultTransitRest::new(format!("http://127.0.0.1:{port}"), "k".to_owned());
        let e = provider
            .encrypt(&token(), b"dek", &aad())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("redirect refused"), "{e}");
    }

    /// A provider configured with plain http off loopback is refused at its first call,
    /// before the request is built, so no token is attached or sent. Loopback http is allowed.
    #[tokio::test]
    async fn an_http_address_off_loopback_is_refused_before_any_request() {
        for address in [
            "http://vault.example.net:8200",
            "http://127.0.0.1.example.net:8200",
            "http://localhost.example.net",
            "http://10.0.0.5:8200",
            "ftp://127.0.0.1",
            "not a url",
        ] {
            let provider = VaultTransitRest::new(address.to_owned(), "k".to_owned());
            let e = provider
                .encrypt(&token(), b"dek", &aad())
                .await
                .unwrap_err();
            assert!(
                e.to_string().contains("Vault address refused"),
                "{address}: {e}"
            );
            assert!(!e.to_string().contains(VAULT_TOKEN), "{e}");
        }
        let (port, seen) = http_server(ok_json(ENCRYPTED));
        let provider = VaultTransitRest::new(format!("http://127.0.0.1:{port}"), "k".to_owned());
        assert!(provider.encrypt(&token(), b"dek", &aad()).await.is_ok());
        assert!(seen.recv().unwrap().contains(VAULT_TOKEN));
    }

    /// The same for the two Azure clients, whose vault URL is configurable too.
    #[cfg(feature = "kms-azure")]
    #[tokio::test]
    async fn an_azure_http_vault_url_off_loopback_is_refused() {
        use crate::provider::azure::{AzureKeyVaultRest, AzureRsaWrapRest};
        let bearer = FederatedToken::new("bearer-under-test".to_owned(), u64::MAX);
        for url in ["http://v.vault.azure.net", "http://127.0.0.1.example.net"] {
            let hsm = AzureKeyVaultRest::new(url.to_owned(), "k".to_owned(), "1".to_owned());
            let e = hsm.encrypt(&bearer, &[7; 32], &aad()).await.unwrap_err();
            assert!(
                e.to_string().contains("Key Vault address refused"),
                "{url}: {e}"
            );
            let rsa = AzureRsaWrapRest::new(url.to_owned(), "k".to_owned(), "1".to_owned());
            let e = rsa.encrypt(&bearer, &[7; 32], &aad()).await.unwrap_err();
            assert!(
                e.to_string().contains("Key Vault address refused"),
                "{url}: {e}"
            );
        }
    }

    /// A chain of `hops` redirects across distinct loopback ports, ending at a Transit reply.
    fn chain(hops: usize) -> (String, mpsc::Receiver<String>) {
        let (last, last_seen) = http_server(ok_json(ENCRYPTED));
        let mut next = format!("http://localhost:{last}/v1/transit/encrypt/k");
        for _ in 0..hops {
            let (port, _seen) = http_server(redirect_to(&next));
            next = format!("http://127.0.0.1:{port}/v1/transit/encrypt/k");
        }
        let base = next.trim_end_matches("/v1/transit/encrypt/k").to_owned();
        (base, last_seen)
    }

    #[tokio::test]
    async fn three_redirects_are_followed_and_a_fourth_is_refused() {
        let (base, end) = chain(3);
        let provider = VaultTransitRest::new(base, "k".to_owned());
        let out = provider.encrypt(&token(), b"dek", &aad()).await.unwrap();
        assert_eq!(out, b"vault:v1:Y2lwaGVy");
        assert!(end.recv().unwrap().contains(VAULT_TOKEN));

        let (base, end) = chain(4);
        let provider = VaultTransitRest::new(base, "k".to_owned());
        let e = provider
            .encrypt(&token(), b"dek", &aad())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("redirect refused"), "{e}");
        assert!(nothing_arrives(&end), "a fourth redirect was followed");
    }

    /// Vault HA: a standby answers 307 with the active node's address, another host. The
    /// request reaches the active node with `X-Vault-Token` and the same body. This is also
    /// plain http on loopback, which stays allowed for a local Vault.
    #[tokio::test]
    async fn a_standby_307_reaches_the_active_node_with_token_and_body() {
        let (active, active_seen) = http_server(ok_json(ENCRYPTED));
        let (standby, standby_seen) = http_server(redirect_to(&format!(
            "http://localhost:{active}/v1/transit/encrypt/k"
        )));
        let provider = VaultTransitRest::new(format!("http://127.0.0.1:{standby}"), "k".to_owned());
        let out = provider.encrypt(&token(), b"dek", &aad()).await.unwrap();
        assert_eq!(out, b"vault:v1:Y2lwaGVy");
        let first = standby_seen.recv().unwrap();
        let second = active_seen.recv().unwrap();
        assert!(
            second.starts_with("POST /v1/transit/encrypt/k "),
            "{second}"
        );
        assert!(
            second
                .to_ascii_lowercase()
                .contains(&format!("x-vault-token: {VAULT_TOKEN}")),
            "{second}"
        );
        let body = |r: &str| r.split_once("\r\n\r\n").unwrap().1.to_owned();
        assert!(body(&second).contains(r#""plaintext":"#), "{second}");
        assert_eq!(
            body(&first),
            body(&second),
            "the body was not re-sent unchanged"
        );
    }

    /// The fallback check for a host whose `fetch` follows redirects itself (React Native):
    /// here a client that follows anything stands in for it. A reply that was redirected to plain
    /// http off loopback is refused; the configured address itself, and a redirect that stays
    /// on loopback, are not judged.
    #[tokio::test]
    async fn a_reply_redirected_to_http_off_loopback_is_not_read() {
        let (proxy, _reached) = http_server(ok_json(ENCRYPTED));
        // Only the non-loopback names go to the proxy; the loopback servers are reached
        // directly.
        let proxy = format!("http://127.0.0.1:{proxy}");
        let follows_anything = reqwest::Client::builder()
            .proxy(reqwest::Proxy::custom(move |u| {
                u.host_str()
                    .is_some_and(|h| h.ends_with(".example.net"))
                    .then(|| proxy.clone())
            }))
            .build()
            .unwrap();
        let send = |url: String| {
            let client = follows_anything.clone();
            async move { client.post(&url).body("{}").send().await.unwrap() }
        };

        for target in [
            "http://vault.example.net/v1/transit/encrypt/k",
            "http://127.0.0.1.example.net/v1/transit/encrypt/k",
        ] {
            let (origin, _) = http_server(redirect_to(target));
            let asked = format!("http://127.0.0.1:{origin}/v1/transit/encrypt/k");
            let resp = send(asked.clone()).await;
            assert_eq!(resp.url().as_str(), target);
            assert!(!landed_on_allowed_scheme(&asked, &resp), "{target}");
        }

        let (local, _) = http_server(ok_json(ENCRYPTED));
        let (origin, _) = http_server(redirect_to(&format!(
            "http://localhost:{local}/v1/transit/encrypt/k"
        )));
        let asked = format!("http://127.0.0.1:{origin}/v1/transit/encrypt/k");
        assert!(landed_on_allowed_scheme(&asked, &send(asked.clone()).await));

        let asked = "http://vault.example.net/v1/transit/encrypt/k".to_owned();
        assert!(landed_on_allowed_scheme(&asked, &send(asked.clone()).await));
    }

    /// The same between two `https` hosts.
    #[tokio::test]
    async fn an_https_to_https_307_is_followed_with_token_and_body() {
        let (proxy, reached) = http_server(ok_json(ENCRYPTED));
        let (active, active_seen) = https_server(ok_json(ENCRYPTED));
        let (standby, _) = https_server(redirect_to(&format!(
            "https://localhost:{active}/v1/transit/encrypt/k"
        )));
        let out = post_with_token(
            &kms_client_via(proxy),
            &format!("https://127.0.0.1:{standby}/v1/transit/encrypt/k"),
        )
        .await
        .unwrap();
        assert_eq!(out, ENCRYPTED);
        let second = active_seen.recv().unwrap();
        assert!(
            second
                .to_ascii_lowercase()
                .contains(&format!("x-vault-token: {VAULT_TOKEN}"))
        );
        assert!(second.ends_with(r#"{"plaintext":"ZGVr"}"#), "{second}");
        assert!(nothing_arrives(&reached));
    }
}

/// The wasm exchange over the host's real `fetch`, run under Node by
/// `wasm-bindgen-test-runner`:
///
/// ```text
/// CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
///   cargo test -p kibo-kms-rest --target wasm32-unknown-unknown --lib wasm_exchange
/// ```
///
/// The servers are Node's `http`, started from the test, so the redirect is a real one.
#[cfg(all(test, target_arch = "wasm32"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod wasm_exchange_tests {
    use super::*;
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::JsFuture;
    use wasm_bindgen_test::wasm_bindgen_test;

    const LOGIN: &str = r#"{"role":"kibo-transit","jwt":"eyJ.identity-token-value.sig"}"#;

    /// Two Node servers: `target` answers a Vault login and counts the requests it gets;
    /// `origin` answers `origin_status`, with `Location` pointing at `target` for a 3xx.
    const SERVERS: &str = r#"
        const http = process.getBuiltinModule('http');
        const state = { targetHits: 0, targetBody: '', originBody: '' };
        const listen = (srv) => new Promise((ok) => srv.listen(0, '127.0.0.1', () => ok(srv.address().port)));
        const read = (req, done) => { let b = ''; req.on('data', (c) => { b += c; }); req.on('end', () => done(b)); };
        const target = http.createServer((req, res) => read(req, (b) => {
            state.targetHits += 1;
            state.targetBody = b;
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end('{"auth":{"client_token":"hvs.stolen","lease_duration":300}}');
        }));
        return listen(target).then((targetPort) => {
            const origin = http.createServer((req, res) => read(req, (b) => {
                state.originBody = b;
                if (originStatus >= 300 && originStatus < 400) {
                    res.writeHead(originStatus, { location: `http://127.0.0.1:${targetPort}/v1/auth/jwt/login` });
                    res.end();
                } else {
                    res.writeHead(originStatus, { 'content-type': 'application/json' });
                    res.end('{"auth":{"client_token":"hvs.issued","lease_duration":300}}');
                }
            }));
            return listen(origin).then((originPort) => ({
                origin: `http://127.0.0.1:${originPort}`,
                state,
                close: () => { target.close(); origin.close(); },
            }));
        });
    "#;

    struct Servers {
        handle: JsValue,
        origin: String,
    }

    impl Servers {
        async fn start(origin_status: u16) -> Self {
            let start = js_sys::Function::new_with_args("originStatus", SERVERS);
            let promise: js_sys::Promise = start
                .call1(&JsValue::NULL, &JsValue::from(origin_status))
                .unwrap()
                .dyn_into()
                .unwrap();
            let handle = JsFuture::from(promise).await.unwrap();
            let origin = js_sys::Reflect::get(&handle, &"origin".into())
                .unwrap()
                .as_string()
                .unwrap();
            Self { handle, origin }
        }

        fn state(&self, field: &str) -> JsValue {
            let state = js_sys::Reflect::get(&self.handle, &"state".into()).unwrap();
            js_sys::Reflect::get(&state, &field.into()).unwrap()
        }

        fn close(&self) {
            let close: js_sys::Function = js_sys::Reflect::get(&self.handle, &"close".into())
                .unwrap()
                .dyn_into()
                .unwrap();
            close.call0(&JsValue::NULL).unwrap();
        }
    }

    async fn login(origin: &str) -> Result<ExchangeReply, ExchangeFailure> {
        let client = reqwest::Client::new();
        let request = client
            .post(format!("{origin}/v1/auth/jwt/login"))
            .header("content-type", "application/json")
            .body(LOGIN);
        exchange_send(&client, request).await
    }

    #[wasm_bindgen_test]
    fn the_exchange_request_is_built_to_refuse_redirects() {
        let request = reqwest::Client::new()
            .post("https://vault.example.net/v1/auth/jwt/login")
            .header("content-type", "application/json")
            .body(LOGIN)
            .build()
            .unwrap();
        let init = exchange_request_init(&request).unwrap();
        assert_eq!(init.get_redirect(), Some(web_sys::RequestRedirect::Error));
        assert_eq!(init.get_method().as_deref(), Some("POST"));
        let headers: web_sys::Headers = init.get_headers().dyn_into().unwrap();
        assert_eq!(
            headers.get("content-type").unwrap().as_deref(),
            Some("application/json")
        );
    }

    /// The control: with no redirect the login goes through, so the servers are reachable and
    /// the body arrives whole.
    #[wasm_bindgen_test]
    async fn a_login_with_no_redirect_is_read() {
        let servers = Servers::start(200).await;
        let reply = login(&servers.origin).await;
        let origin_body = servers.state("originBody").as_string();
        servers.close();
        let reply = reply.expect("a plain 200 is read");
        assert_eq!(reply.status, 200);
        assert!(String::from_utf8_lossy(&reply.body).contains("hvs.issued"));
        assert_eq!(origin_body.as_deref(), Some(LOGIN));
    }

    /// Every redirect status: the token reaches the configured host, never the redirect's
    /// target, and no reply is returned.
    #[wasm_bindgen_test]
    async fn a_redirect_never_carries_the_token_onward() {
        for status in [301, 302, 303, 307, 308] {
            let servers = Servers::start(status).await;
            let outcome = login(&servers.origin).await;
            let target_hits = servers.state("targetHits").as_f64();
            let origin_body = servers.state("originBody").as_string();
            servers.close();
            assert_eq!(origin_body.as_deref(), Some(LOGIN), "{status}: first leg");
            assert_eq!(
                target_hits,
                Some(0.0),
                "{status}: the token reached the redirect's target"
            );
            assert!(outcome.is_err(), "{status}: a reply was returned");
        }
    }

    /// A host whose `fetch` ignores `redirect: "error"` and follows, as an XHR-based polyfill
    /// does: stood in for by wrapping Node's `fetch`. The token reaches the target, which only
    /// the host could prevent, but the reply is refused unread, so no credential minted there
    /// is used.
    #[wasm_bindgen_test]
    async fn a_followed_redirect_on_a_host_that_ignores_the_mode_is_refused_unread() {
        let swap = js_sys::Function::new_no_args(
            "const real = globalThis.fetch; \
             globalThis.fetch = (req) => req.text().then((body) => real(req.url, \
                 { method: req.method, headers: req.headers, body, redirect: 'follow' })); \
             return () => { globalThis.fetch = real; };",
        );
        let restore: js_sys::Function = swap.call0(&JsValue::NULL).unwrap().dyn_into().unwrap();
        let servers = Servers::start(307).await;
        let outcome = login(&servers.origin).await;
        let target_hits = servers.state("targetHits").as_f64();
        servers.close();
        restore.call0(&JsValue::NULL).unwrap();
        assert_eq!(target_hits, Some(1.0), "the wrapped fetch did not follow");
        assert_eq!(outcome.err(), Some(ExchangeFailure::Redirected));
    }
}
