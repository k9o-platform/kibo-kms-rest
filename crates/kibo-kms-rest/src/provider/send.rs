//! The one way a provider sends a KMS or Transit request, on native and wasm alike.
//!
//! - **The configured address is checked before any credential is attached:** `https`, or
//!   `http` only on a loopback host, read from the parsed URL; see [`kms_post`].
//! - **Redirects follow the same three rules on every target:** at most
//!   [`crate::redirect::MAX_KMS_REDIRECTS`] hops, none to plain `http` off loopback, and a
//!   cross-host `https` hop followed with its headers and body for 307 and 308. Native builds
//!   get this from reqwest's redirect policy. In wasm, reqwest's `fetch` backend can't take a
//!   redirect setting, so each request goes through the host's `fetch` with
//!   `redirect: "manual"` and this module follows every hop itself; see [`kms_send`].

use reqwest::Url;

use super::KMS_CALL_TIMEOUT;
use crate::redirect::scheme_allowed;

/// Why a KMS request returned no reply. Every variant's text is fixed and carries no URL,
/// header or body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KmsSendError {
    /// The configured address is plain `http` on a host that is not loopback, or not a URL.
    InsecureAddress,
    /// The HTTP client could not be built.
    Client,
    /// The call ran past its deadline.
    Timeout,
    /// The host could not be reached. The wasm `fetch` does not tell this apart.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    Connect,
    /// A redirect was refused.
    Redirect,
    /// The request could not be sent as built.
    Request,
    /// Any other transport failure.
    Transport,
    /// The reply's body could not be read; carries the reply's status.
    Body(u16),
}

impl KmsSendError {
    /// The status and fixed detail for the provider's error, `service` naming the KMS.
    pub(crate) fn detail(self, service: &str) -> (Option<u16>, String) {
        let category = match self {
            Self::InsecureAddress => {
                return (
                    None,
                    format!(
                        "{service} address refused: it must be https, or http on a loopback host"
                    ),
                );
            }
            Self::Client => return (None, "failed to build the HTTPS client".to_owned()),
            Self::Body(status) => {
                return (
                    Some(status),
                    format!("failed to read the {service} response body"),
                );
            }
            Self::Timeout => "timeout",
            Self::Connect => "connection failure",
            Self::Redirect => "redirect refused",
            Self::Request => "request error",
            Self::Transport => "transport error",
        };
        (None, format!("{service} request failed ({category})"))
    }
}

/// A KMS reply: its status and body.
pub(crate) struct KmsReply {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
}

/// A bounded POST to a KMS: every provider's one way to start a request. An address that is
/// plain `http` off loopback is refused here, before the caller attaches any credential.
pub(crate) fn kms_post(url: &str) -> Result<reqwest::RequestBuilder, KmsSendError> {
    let parsed = Url::parse(url).map_err(|_| KmsSendError::InsecureAddress)?;
    if !scheme_allowed(&parsed) {
        return Err(KmsSendError::InsecureAddress);
    }
    Ok(super::kms_client_builder()
        .build()
        .map_err(|_| KmsSendError::Client)?
        .post(parsed)
        .timeout(KMS_CALL_TIMEOUT))
}

/// Send a request started by [`kms_post`] and read the reply. reqwest's redirect policy on
/// the client applies the redirect rules hop by hop.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn kms_send(request: reqwest::RequestBuilder) -> Result<KmsReply, KmsSendError> {
    let (client, request) = request.build_split();
    let request = request.map_err(|_| KmsSendError::Request)?;
    let requested = request.url().as_str().to_owned();
    let response = client.execute(request).await.map_err(|e| {
        if e.is_timeout() {
            KmsSendError::Timeout
        } else if e.is_connect() {
            KmsSendError::Connect
        } else if e.is_redirect() {
            KmsSendError::Redirect
        } else if e.is_request() {
            KmsSendError::Request
        } else {
            KmsSendError::Transport
        }
    })?;
    if !crate::redirect::landed_on_allowed_scheme(&requested, &response) {
        return Err(KmsSendError::Redirect);
    }
    let status = response.status().as_u16();
    let body = response
        .bytes()
        .await
        .map_err(|_| KmsSendError::Body(status))?;
    Ok(KmsReply {
        status,
        body: body.to_vec(),
    })
}

/// Send a request started by [`kms_post`] with the host's `fetch`, following redirects here.
///
/// Each hop is one `fetch` with `redirect: "manual"`, so the host returns the 3xx instead of
/// following it. A redirect is then followed only as [`crate::redirect::check_kms_redirect`]
/// allows, with the method, body and headers [`crate::redirect::follow_redirect`] gives, which
/// are what reqwest sends on native builds. The whole call, every hop, has one deadline.
///
/// - A browser answers `manual` with an opaque-redirect response (type `opaqueredirect`,
///   status 0) whose `Location` it hides. Nothing can be checked or followed, so it is
///   refused.
/// - React Native's `fetch` ignores `redirect` and follows every redirect itself, so per-hop
///   refusal and the hop limit do not apply there. A reply that was redirected and ended on
///   plain `http` off loopback is still refused unread, but by then the request, credential
///   included, has been sent to every hop. The OS's own cleartext blocks (App Transport
///   Security on iOS, the cleartext traffic policy on Android) stop plain `http` there unless
///   the app has opted out.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn kms_send(request: reqwest::RequestBuilder) -> Result<KmsReply, KmsSendError> {
    use crate::redirect::{HopOutcome, check_kms_redirect, follow_redirect, hop_outcome};

    let request = request.build().map_err(|_| KmsSendError::Request)?;
    let deadline = Deadline::start(request.timeout().copied())?;
    let mut url = request.url().clone();
    let mut method = request.method().as_str().to_owned();
    let mut headers = request.headers().clone();
    let mut body: Option<Vec<u8>> = request
        .body()
        .and_then(reqwest::Body::as_bytes)
        .map(<[u8]>::to_vec);

    let mut hop = 0;
    loop {
        let response = fetch_once(&url, &method, &headers, body.as_deref(), &deadline).await?;
        let status = response.status();
        let location = response.headers().get("location").ok().flatten();
        match hop_outcome(
            response.type_() == web_sys::ResponseType::Opaqueredirect,
            status,
            location.is_some(),
        ) {
            HopOutcome::Refuse => return Err(KmsSendError::Redirect),
            HopOutcome::Final => {
                if response.redirected()
                    && !crate::redirect::redirected_reply_allowed(url.as_str(), &response.url())
                {
                    return Err(KmsSendError::Redirect);
                }
                let buffer = match response.array_buffer() {
                    Ok(promise) => wasm_bindgen_futures::JsFuture::from(promise).await.ok(),
                    Err(_) => None,
                };
                let bytes = buffer
                    .map(|b| js_sys::Uint8Array::new(&b).to_vec())
                    .ok_or(KmsSendError::Body(status))?;
                return Ok(KmsReply {
                    status,
                    body: bytes,
                });
            }
            HopOutcome::Follow => {
                hop += 1;
                let next = location
                    .and_then(|l| url.join(&l).ok())
                    .ok_or(KmsSendError::Redirect)?;
                check_kms_redirect(&next, hop).map_err(|_| KmsSendError::Redirect)?;
                let after = follow_redirect(status, &method, &url, &next);
                for name in after.drop_headers {
                    headers.remove(name);
                }
                if !after.keep_body {
                    body = None;
                }
                method = after.method;
                url = next;
            }
        }
    }
}

/// One `fetch` with `redirect: "manual"` under the call's deadline.
#[cfg(target_arch = "wasm32")]
async fn fetch_once(
    url: &Url,
    method: &str,
    headers: &reqwest::header::HeaderMap,
    body: Option<&[u8]>,
    deadline: &Deadline,
) -> Result<web_sys::Response, KmsSendError> {
    use wasm_bindgen::JsCast;

    let init = kms_request_init(method, headers, body).map_err(|_| KmsSendError::Request)?;
    init.set_signal(Some(&deadline.controller.signal()));
    let request = web_sys::Request::new_with_str_and_init(url.as_str(), &init)
        .map_err(|_| KmsSendError::Request)?;
    let global = js_sys::global();
    let fetch: js_sys::Function = js_sys::Reflect::get(&global, &"fetch".into())
        .ok()
        .and_then(|f| f.dyn_into().ok())
        .ok_or(KmsSendError::Transport)?;
    let promise: js_sys::Promise = fetch
        .call1(&global, &request)
        .ok()
        .and_then(|p| p.dyn_into().ok())
        .ok_or(KmsSendError::Transport)?;
    match wasm_bindgen_futures::JsFuture::from(promise).await {
        Ok(response) => response.dyn_into().map_err(|_| KmsSendError::Transport),
        Err(_) if deadline.controller.signal().aborted() => Err(KmsSendError::Timeout),
        Err(_) => Err(KmsSendError::Transport),
    }
}

/// The `fetch` init for one KMS hop: method, headers, body, and `redirect: "manual"`, so the
/// host hands back a 3xx instead of following it (Fetch Standard, request redirect mode).
#[cfg(target_arch = "wasm32")]
pub(crate) fn kms_request_init(
    method: &str,
    headers: &reqwest::header::HeaderMap,
    body: Option<&[u8]>,
) -> Result<web_sys::RequestInit, wasm_bindgen::JsValue> {
    let init = web_sys::RequestInit::new();
    init.set_method(method);
    let js_headers = web_sys::Headers::new()?;
    for (name, value) in headers {
        let value = value
            .to_str()
            .map_err(|_| wasm_bindgen::JsValue::from_str("a header value is not visible ASCII"))?;
        js_headers.append(name.as_str(), value)?;
    }
    init.set_headers(&js_headers);
    if let Some(bytes) = body {
        init.set_body(&js_sys::Uint8Array::from(bytes));
    }
    init.set_redirect(web_sys::RequestRedirect::Manual);
    Ok(init)
}

/// One deadline over every hop of a call: an `AbortController` aborted by a host timer.
#[cfg(target_arch = "wasm32")]
struct Deadline {
    controller: web_sys::AbortController,
    timer: Option<wasm_bindgen::JsValue>,
}

#[cfg(target_arch = "wasm32")]
impl Deadline {
    fn start(timeout: Option<std::time::Duration>) -> Result<Self, KmsSendError> {
        use wasm_bindgen::JsCast;

        let controller = web_sys::AbortController::new().map_err(|_| KmsSendError::Client)?;
        let timer = match timeout {
            None => None,
            Some(limit) => {
                let abort = controller.clone();
                let on_timeout =
                    wasm_bindgen::closure::Closure::once_into_js(move || abort.abort());
                let global = js_sys::global();
                let set_timeout: js_sys::Function =
                    js_sys::Reflect::get(&global, &"setTimeout".into())
                        .ok()
                        .and_then(|f| f.dyn_into().ok())
                        .ok_or(KmsSendError::Client)?;
                let millis = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX);
                Some(
                    set_timeout
                        .call2(&global, &on_timeout, &millis.into())
                        .map_err(|_| KmsSendError::Client)?,
                )
            }
        };
        Ok(Self { controller, timer })
    }
}

/// Stop the timer however the call ends, so a finished call holds nothing open.
#[cfg(target_arch = "wasm32")]
impl Drop for Deadline {
    fn drop(&mut self) {
        use wasm_bindgen::JsCast;

        let Some(timer) = &self.timer else { return };
        let global = js_sys::global();
        if let Some(clear) = js_sys::Reflect::get(&global, &"clearTimeout".into())
            .ok()
            .and_then(|f| f.dyn_into::<js_sys::Function>().ok())
        {
            let _ = clear.call1(&global, timer);
        }
    }
}

/// The wasm KMS transport over the host's real `fetch`, run under Node by
/// `wasm-bindgen-test-runner`:
///
/// ```text
/// CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER=wasm-bindgen-test-runner \
///   cargo test -p kibo-kms-rest --target wasm32-unknown-unknown --features kms-vault --lib wasm_
/// ```
///
/// Node's `fetch` honours `redirect: "manual"` by returning the 3xx with its `Location`, so
/// these exercise the crate's own per-hop following. `0.0.0.0` stands in for a host that is
/// not loopback: it is outside 127.0.0.0/8, and Node reaches a server listening on all
/// interfaces through it.
#[cfg(all(test, target_arch = "wasm32", feature = "kms-vault"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod wasm_kms_tests {
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::JsFuture;
    use wasm_bindgen_test::wasm_bindgen_test;

    use crate::auth::FederatedToken;
    use crate::provider::vault::VaultTransitRest;
    use crate::provider::{AadContext, AttestationTier, KmsRestProvider};
    use crate::strategy::Strategy;

    const VAULT_TOKEN: &str = "hvs.transit-token-under-test";
    const ENCRYPTED: &str = r#"{"data":{"ciphertext":"vault:v1:Y2lwaGVy"}}"#;

    /// Node servers from a JSON list, started last to first so each redirect knows its
    /// target's port. A server with `to` answers `status` with `Location` pointing at server
    /// `to` under `host`; one without answers `status` with `body`. Every request is recorded.
    const SERVERS: &str = r#"
        const http = process.getBuiltinModule('http');
        const specs = JSON.parse(specsJson);
        const ports = new Array(specs.length);
        const seen = specs.map(() => []);
        const servers = [];
        const listen = (srv, bind) => new Promise((ok) => srv.listen(0, bind, () => ok(srv.address().port)));
        let chain = Promise.resolve();
        for (let i = specs.length - 1; i >= 0; i -= 1) {
            chain = chain.then(() => {
                const s = specs[i];
                const srv = http.createServer((req, res) => {
                    let b = '';
                    req.on('data', (c) => { b += c; });
                    req.on('end', () => {
                        seen[i].push({ method: req.method, headers: req.headers, body: b });
                        if (s.to !== undefined) {
                            res.writeHead(s.status, { location: `http://${s.host}:${ports[s.to]}/v1/transit/encrypt/k` });
                            res.end();
                        } else {
                            res.writeHead(s.status, { 'content-type': 'application/json' });
                            res.end(s.body || '');
                        }
                    });
                });
                servers.push(srv);
                return listen(srv, s.bind || '127.0.0.1').then((p) => { ports[i] = p; });
            });
        }
        return chain.then(() => ({
            base: `http://127.0.0.1:${ports[0]}`,
            seen,
            close: () => servers.forEach((srv) => srv.close()),
        }));
    "#;

    struct Servers {
        handle: JsValue,
        base: String,
    }

    impl Servers {
        async fn start(specs: &str) -> Self {
            let start = js_sys::Function::new_with_args("specsJson", SERVERS);
            let promise: js_sys::Promise = start
                .call1(&JsValue::NULL, &JsValue::from_str(specs))
                .unwrap()
                .dyn_into()
                .unwrap();
            let handle = JsFuture::from(promise).await.unwrap();
            let base = js_sys::Reflect::get(&handle, &"base".into())
                .unwrap()
                .as_string()
                .unwrap();
            Self { handle, base }
        }

        /// The requests server `i` received, as `(method, x-vault-token, content-type, body)`.
        fn seen(&self, i: u32) -> Vec<(String, Option<String>, Option<String>, String)> {
            let all = js_sys::Reflect::get(&self.handle, &"seen".into()).unwrap();
            let list: js_sys::Array = js_sys::Reflect::get_u32(&all, i).unwrap().into();
            list.iter()
                .map(|r| {
                    let get = |k: &str| js_sys::Reflect::get(&r, &k.into()).unwrap();
                    let headers = get("headers");
                    let header = |k: &str| {
                        js_sys::Reflect::get(&headers, &k.into())
                            .unwrap()
                            .as_string()
                    };
                    (
                        get("method").as_string().unwrap(),
                        header("x-vault-token"),
                        header("content-type"),
                        get("body").as_string().unwrap(),
                    )
                })
                .collect()
        }
    }

    impl Drop for Servers {
        fn drop(&mut self) {
            let close: js_sys::Function = js_sys::Reflect::get(&self.handle, &"close".into())
                .unwrap()
                .dyn_into()
                .unwrap();
            close.call0(&JsValue::NULL).unwrap();
        }
    }

    fn redirect(status: u16, to: usize, host: &str) -> String {
        format!(r#"{{"status":{status},"to":{to},"host":"{host}"}}"#)
    }

    fn reply(bind: &str) -> String {
        format!(
            r#"{{"status":200,"bind":"{bind}","body":{}}}"#,
            serde_json::to_string(ENCRYPTED).unwrap()
        )
    }

    async fn encrypt(base: &str) -> crate::error::Result<Vec<u8>> {
        let provider = VaultTransitRest::new(base.to_owned(), "k".to_owned());
        let token = FederatedToken::new(VAULT_TOKEN.to_owned(), u64::MAX);
        let aad = AadContext {
            version: 1,
            strategy: Strategy::LocalEnvelope,
            attestation_tier: AttestationTier::Software,
            encryption_context: vec![],
            project_id: None,
        };
        provider.encrypt(&token, b"dek", &aad).await
    }

    #[wasm_bindgen_test]
    fn each_hop_is_sent_with_manual_redirects() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-vault-token", VAULT_TOKEN.parse().unwrap());
        let init = super::kms_request_init("POST", &headers, Some(b"{}")).unwrap();
        assert_eq!(init.get_redirect(), Some(web_sys::RequestRedirect::Manual));
        assert_eq!(init.get_method().as_deref(), Some("POST"));
    }

    /// Vault HA: a standby's 307 to the active node, another host (`localhost` against
    /// 127.0.0.1, another port), is followed with `X-Vault-Token` and the same body.
    #[wasm_bindgen_test]
    async fn a_standby_307_reaches_the_active_node_with_token_and_body() {
        let servers = Servers::start(&format!(
            "[{},{}]",
            redirect(307, 1, "localhost"),
            reply("127.0.0.1")
        ))
        .await;
        let out = encrypt(&servers.base).await.unwrap();
        assert_eq!(out, b"vault:v1:Y2lwaGVy");
        let standby = servers.seen(0);
        let active = servers.seen(1);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].0, "POST");
        assert_eq!(active[0].1.as_deref(), Some(VAULT_TOKEN));
        assert!(active[0].3.contains(r#""plaintext":"#), "{}", active[0].3);
        assert_eq!(
            active[0].3, standby[0].3,
            "the body was not re-sent unchanged"
        );
    }

    /// A redirect to plain http off loopback is refused before it is followed: the target
    /// never receives the request, and so never the token.
    #[wasm_bindgen_test]
    async fn a_redirect_to_http_off_loopback_is_refused_before_the_token_moves() {
        for status in [301, 302, 303, 307, 308] {
            let servers = Servers::start(&format!(
                "[{},{}]",
                redirect(status, 1, "0.0.0.0"),
                reply("0.0.0.0")
            ))
            .await;
            let e = encrypt(&servers.base).await.unwrap_err();
            assert!(e.to_string().contains("redirect refused"), "{status}: {e}");
            assert_eq!(servers.seen(0)[0].1.as_deref(), Some(VAULT_TOKEN));
            assert!(
                servers.seen(1).is_empty(),
                "{status}: the target was reached"
            );
        }
    }

    /// A configured address that is plain http off loopback is refused before any request.
    #[wasm_bindgen_test]
    async fn an_http_address_off_loopback_is_refused_before_any_request() {
        let servers = Servers::start(&format!("[{}]", reply("0.0.0.0"))).await;
        let off_loopback = servers.base.replace("127.0.0.1", "0.0.0.0");
        let e = encrypt(&off_loopback).await.unwrap_err();
        assert!(e.to_string().contains("Vault address refused"), "{e}");
        assert!(servers.seen(0).is_empty(), "the request was sent");
        assert!(
            encrypt(&servers.base).await.is_ok(),
            "loopback http stays allowed"
        );
    }

    fn chain(hops: usize) -> String {
        let mut specs: Vec<String> = (0..hops)
            .map(|i| redirect(307, i + 1, "localhost"))
            .collect();
        specs.push(reply("127.0.0.1"));
        format!("[{}]", specs.join(","))
    }

    #[wasm_bindgen_test]
    async fn three_redirects_are_followed_and_a_fourth_is_refused() {
        let servers = Servers::start(&chain(3)).await;
        assert_eq!(encrypt(&servers.base).await.unwrap(), b"vault:v1:Y2lwaGVy");
        assert_eq!(servers.seen(3)[0].1.as_deref(), Some(VAULT_TOKEN));

        let servers = Servers::start(&chain(4)).await;
        let e = encrypt(&servers.base).await.unwrap_err();
        assert!(e.to_string().contains("redirect refused"), "{e}");
        assert!(
            servers.seen(3).len() == 1,
            "the third redirect was not followed"
        );
        assert!(servers.seen(4).is_empty(), "a fourth redirect was followed");
    }

    /// 303 turns the POST into a GET without its body, as reqwest does natively; the token
    /// header goes on.
    #[wasm_bindgen_test]
    async fn a_303_is_followed_as_a_get_without_the_body() {
        let servers = Servers::start(&format!(
            "[{},{}]",
            redirect(303, 1, "localhost"),
            reply("127.0.0.1")
        ))
        .await;
        let _ = encrypt(&servers.base).await;
        let target = servers.seen(1);
        assert_eq!(target.len(), 1);
        assert_eq!(target[0].0, "GET");
        assert_eq!(target[0].1.as_deref(), Some(VAULT_TOKEN));
        assert_eq!(target[0].2, None, "content-type was kept without a body");
        assert_eq!(target[0].3, "");
    }

    /// A host whose `fetch` ignores `redirect` and follows itself, as React Native's does,
    /// stood in for by wrapping Node's `fetch`. The token reaches the target, which only the
    /// host could prevent, but the reply is refused unread.
    #[wasm_bindgen_test]
    async fn a_host_that_follows_itself_still_gets_the_reply_refused() {
        let swap = js_sys::Function::new_no_args(
            "const real = globalThis.fetch; \
             globalThis.fetch = (req) => req.text().then((body) => real(req.url, \
                 { method: req.method, headers: req.headers, body, redirect: 'follow' })); \
             return () => { globalThis.fetch = real; };",
        );
        let restore: js_sys::Function = swap.call0(&JsValue::NULL).unwrap().dyn_into().unwrap();
        let servers = Servers::start(&format!(
            "[{},{}]",
            redirect(307, 1, "0.0.0.0"),
            reply("0.0.0.0")
        ))
        .await;
        let outcome = encrypt(&servers.base).await;
        restore.call0(&JsValue::NULL).unwrap();
        assert_eq!(servers.seen(1).len(), 1, "the wrapped fetch did not follow");
        let e = outcome.unwrap_err();
        assert!(e.to_string().contains("redirect refused"), "{e}");
    }
}
