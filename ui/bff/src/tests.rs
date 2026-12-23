// SPDX-License-Identifier: Apache-2.0
//! The identity check, through the real router and a stand-in for the
//! management API that answers with the request headers it got.

use std::hash::{BuildHasher, RandomState};
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::{middleware, Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use tower::ServiceExt as _;

use crate::identity::{self, ProxySecret};
use crate::{app, AppState};

const USER: &str = "7f0c-subject";
const EMAIL: &str = "alice@example.mil";

/// A different value in every run, so that no test holds a password.
fn random_secret() -> String {
    let half = |n: u8| format!("{:016x}", RandomState::new().hash_one(n));
    half(0) + &half(1)
}

fn proof(user: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{user}:{secret}")))
}

type Headers = Vec<(&'static str, String)>;

/// What oauth2-proxy sends for a signed-in user.
fn from_proxy(secret: &str) -> Headers {
    vec![
        ("authorization", proof(USER, secret)),
        ("x-forwarded-user", USER.into()),
        ("x-forwarded-email", EMAIL.into()),
        ("x-forwarded-groups", "operators,staff".into()),
    ]
}

fn without(mut headers: Headers, name: &str) -> Headers {
    headers.retain(|(n, _)| *n != name);
    headers
}

fn with(mut headers: Headers, name: &'static str, value: &str) -> Headers {
    headers.push((name, value.into()));
    headers
}

fn replaced(headers: Headers, name: &'static str, value: &str) -> Headers {
    with(without(headers, name), name, value)
}

/// Every identity header as the management API gets it, repeats included.
async fn echo(headers: HeaderMap) -> Json<Value> {
    let seen = headers.iter().filter(|(name, _)| {
        let name = name.as_str();
        name == "authorization" || name.starts_with("x-")
    });
    Json(
        seen.map(|(n, v)| json!([n.as_str(), v.to_str().unwrap()]))
            .collect(),
    )
}

async fn bff(secret: Option<String>) -> Router {
    log();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let upstream = Router::new().fallback(echo);
    tokio::spawn(async move { axum::serve(listener, upstream).await });
    let state = AppState {
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
        radius_metrics_url: url.clone(),
        radius_health_url: url.clone(),
        radius_api_url: url,
    };
    app(state, ProxySecret::new(secret).unwrap(), "/nonexistent")
}

async fn send(bff: &Router, method: &str, path: &str, headers: &Headers) -> (StatusCode, String) {
    let mut req = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        req = req.header(*name, value);
    }
    let req = req
        .header("content-type", "application/json")
        .body(Body::from("{}"));
    let res = bff.clone().oneshot(req.unwrap()).await.unwrap();
    let status = res.status();
    let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

/// The identity headers that arrive at the management API.
async fn forwarded(bff: &Router, headers: &Headers) -> Value {
    let (status, body) = send(bff, "GET", "/api/clients", headers).await;
    assert_eq!(status, StatusCode::OK);
    serde_json::from_str(&body).unwrap()
}

fn genuine() -> Value {
    json!([
        ["x-auth-request-user", USER],
        ["x-auth-request-email", EMAIL],
        ["x-auth-request-groups", "operators,staff"],
    ])
}

fn forged() -> Headers {
    vec![
        ("X-Auth-Request-User", "mallory".into()),
        ("x-auth-request-user", "mallory2".into()),
        ("X-AUTH-REQUEST-EMAIL", "mallory@example.mil".into()),
        ("x-auth-request-groups", "policy-admins".into()),
        ("x-auth-request-groups", "more".into()),
        ("x_forwarded_user", "mallory".into()),
        ("x_forwarded_groups", "policy-admins".into()),
        ("x-forwarded_groups", "policy-admins".into()),
    ]
}

#[tokio::test]
async fn identity_reaches_the_management_api() {
    let secret = random_secret();
    let bff = bff(Some(secret.clone())).await;
    // Exactly these headers: the proof is not among them.
    assert!(
        forwarded(&bff, &from_proxy(&secret)).await == genuine(),
        "GET"
    );
    for (method, path) in [("PUT", "/api/policy"), ("POST", "/api/policy/dry-run")] {
        let (status, body) = send(&bff, method, path, &from_proxy(&secret)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            serde_json::from_str::<Value>(&body).unwrap() == genuine(),
            "{method}"
        );
    }
}

#[tokio::test]
async fn me_shows_the_checked_identity() {
    let secret = random_secret();
    let bff = bff(Some(secret.clone())).await;
    let headers = [from_proxy(&secret), forged()].concat();
    let (_, body) = send(&bff, "GET", "/api/me", &headers).await;
    let me: Value = serde_json::from_str(&body).unwrap();
    assert!(me == json!({"user": USER, "email": EMAIL, "groups": ["operators", "staff"]}));
}

#[tokio::test]
async fn headers_of_the_client_are_not_an_identity() {
    let secret = random_secret();
    let bff = bff(Some(secret.clone())).await;
    let headers = [forged(), from_proxy(&secret)].concat();
    assert!(forwarded(&bff, &headers).await == genuine());
}

/// The management API counts the absent key against the caller.
#[tokio::test]
async fn forged_groups_do_not_replace_missing_ones() {
    let secret = random_secret();
    let bff = bff(Some(secret.clone())).await;
    let headers = [forged(), without(from_proxy(&secret), "x-forwarded-groups")].concat();
    let expected = json!([
        ["x-auth-request-user", USER],
        ["x-auth-request-email", EMAIL]
    ]);
    assert!(forwarded(&bff, &headers).await == expected);
}

#[tokio::test]
async fn a_request_without_a_proven_identity_is_refused() {
    let secret = random_secret();
    let bff = bff(Some(secret.clone())).await;
    let good = from_proxy(&secret);
    let longer = format!("{secret}x");
    let proof_of_user = proof(USER, &secret);
    let cases = [
        ("no headers", vec![]),
        ("only client headers", forged()),
        ("no proof", without(good.clone(), "authorization")),
        (
            "wrong secret",
            replaced(
                good.clone(),
                "authorization",
                &proof(USER, &random_secret()),
            ),
        ),
        (
            "empty secret",
            replaced(good.clone(), "authorization", &proof(USER, "")),
        ),
        (
            "blank secret",
            replaced(good.clone(), "authorization", &proof(USER, " ")),
        ),
        (
            "prefix of the secret",
            replaced(good.clone(), "authorization", &proof(USER, &secret[..31])),
        ),
        (
            "secret with a suffix",
            replaced(good.clone(), "authorization", &proof(USER, &longer)),
        ),
        (
            "truncated proof",
            replaced(
                good.clone(),
                "authorization",
                &proof_of_user[..proof_of_user.len() - 1],
            ),
        ),
        (
            "proof with a suffix",
            replaced(good.clone(), "authorization", &format!("{proof_of_user}x")),
        ),
        ("empty proof", replaced(good.clone(), "authorization", "")),
        (
            "another scheme",
            replaced(good.clone(), "authorization", &format!("Bearer {secret}")),
        ),
        (
            "two proofs",
            with(good.clone(), "authorization", &proof(USER, &secret)),
        ),
        (
            "proof of another user",
            replaced(good.clone(), "x-forwarded-user", "mallory"),
        ),
        ("no user", without(good.clone(), "x-forwarded-user")),
        ("two users", with(good.clone(), "x-forwarded-user", USER)),
        (
            "joined users",
            replaced(good.clone(), "x-forwarded-user", &format!("mallory,{USER}")),
        ),
        ("no email", without(good.clone(), "x-forwarded-email")),
        (
            "empty email",
            replaced(good.clone(), "x-forwarded-email", ""),
        ),
        (
            "blank email",
            replaced(good.clone(), "x-forwarded-email", " "),
        ),
        ("two emails", with(good.clone(), "x-forwarded-email", EMAIL)),
        (
            "joined emails",
            replaced(
                good.clone(),
                "x-forwarded-email",
                "m@example.mil,a@example.mil",
            ),
        ),
        (
            "email that is not ASCII",
            replaced(good.clone(), "x-forwarded-email", "jos\u{e9}@example.mil"),
        ),
        (
            "two groups headers",
            with(good.clone(), "x-forwarded-groups", "policy-admins"),
        ),
    ];
    for (name, headers) in cases {
        let (status, body) = send(&bff, "GET", "/api/clients", &headers).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}");
        assert!(body == "no identity from oauth2-proxy", "{name}: body");
    }
}

#[tokio::test]
async fn every_api_route_needs_the_proof_and_the_probe_does_not() {
    let bff = bff(Some(random_secret())).await;
    for path in [
        "me",
        "health",
        "overview",
        "status",
        "clients",
        "users",
        "sessions",
        "policy",
        "dictionary",
    ] {
        let (status, _) = send(&bff, "GET", &format!("/api/{path}"), &vec![]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    for (method, path) in [("PUT", "/api/policy"), ("POST", "/api/policy/dry-run")] {
        let (status, _) = send(&bff, method, path, &vec![]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let (status, body) = send(&bff, "GET", "/healthz", &vec![]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "ok"));
}

#[tokio::test]
async fn without_a_configured_secret_no_identity_is_forwarded() {
    let cases = [
        ("unset", None),
        ("empty", Some("")),
        ("spaces", Some("  ")),
        ("other whitespace", Some("\n\t")),
    ];
    for (case, secret) in cases {
        let bff = bff(secret.map(str::to_string)).await;
        // The proof matches what is configured, and still does not count.
        let headers = [from_proxy(secret.unwrap_or_default()), forged()].concat();
        assert!(forwarded(&bff, &headers).await == json!([]), "{case}");
        let (_, me) = send(&bff, "GET", "/api/me", &headers).await;
        assert!(
            me == r#"{"email":null,"groups":[],"user":null}"#,
            "{case}: /api/me"
        );
    }
}

/// A handler that reads headers must find neither the proof nor a value that
/// a client sent.
#[tokio::test]
async fn handlers_do_not_see_identity_headers() {
    let secret = random_secret();
    let removed = [
        "authorization",
        "x-forwarded-user",
        "x-forwarded-email",
        "x-forwarded-groups",
        "x-auth-request-user",
        "x-auth-request-email",
        "x-auth-request-groups",
    ];
    let headers = [from_proxy(&secret), forged()].concat();
    for configured in [Some(secret.clone()), None] {
        let state = ProxySecret::new(configured).unwrap();
        let has_secret = state.is_configured();
        let router = Router::new()
            .fallback(echo)
            .layer(middleware::from_fn_with_state(state, identity::establish));
        let (status, body) = send(&router, "GET", "/", &headers).await;
        assert_eq!(status, StatusCode::OK, "secret: {has_secret}");
        let seen: Vec<(String, String)> = serde_json::from_str(&body).unwrap();
        for name in removed {
            assert!(
                seen.iter().all(|(n, _)| n != name),
                "secret: {has_secret}, {name}"
            );
        }
    }
}

/// `random_secret` has exactly the shortest accepted length.
#[test]
fn a_short_secret_is_refused() {
    let secret = random_secret();
    assert!(ProxySecret::new(Some(secret.clone())).is_ok());
    for short in [secret[1..].to_string(), format!("{} \n", &secret[1..])] {
        let error = ProxySecret::new(Some(short)).err().map(|e| e.to_string());
        let error = error.expect("a short secret is an error");
        assert!(!error.contains(&secret[1..]), "the message shows the value");
    }
}

/// The only test that touches this variable, so the steps are in one test.
#[tokio::test]
async fn the_secret_comes_from_the_documented_variable() {
    const VAR: &str = "UI_PROXY_SECRET";
    std::env::remove_var(VAR);
    assert!(!ProxySecret::from_env().unwrap().is_configured(), "unset");
    std::env::set_var(VAR, " ");
    assert!(!ProxySecret::from_env().unwrap().is_configured(), "blank");
    let secret = random_secret();
    std::env::set_var(VAR, &secret);
    assert!(ProxySecret::from_env().unwrap().is_configured(), "set");

    // Not UTF-8: the start fails, and the message does not show the value.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        let bytes = [secret.as_bytes(), &[0xff]].concat();
        std::env::set_var(VAR, std::ffi::OsString::from_vec(bytes));
        let error = ProxySecret::from_env().err().map(|e| format!("{e:?}"));
        std::env::remove_var(VAR);
        let error = error.expect("a value that is not UTF-8 is an error");
        assert!(error.contains(VAR), "the message names the variable");
        assert!(!error.contains(&secret), "the message shows the value");
    }
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The log of every test in this binary. One subscriber for the process:
/// tracing caches per process whether a log line is wanted.
fn log() -> &'static Log {
    static LOG: OnceLock<Log> = OnceLock::new();
    LOG.get_or_init(|| {
        let log = Log::default();
        let writer = log.clone();
        tracing_subscriber::fmt()
            .with_env_filter("radius_ui_bff=trace,tower_http=trace")
            .with_writer(move || writer.clone())
            .init();
        log
    })
}

/// At the most verbose level of this service and its HTTP layer.
#[tokio::test]
async fn a_refusal_logs_the_reason_but_no_value() {
    let (secret, wrong) = (random_secret(), random_secret());
    let bff = bff(Some(secret.clone())).await;
    send(&bff, "GET", "/api/clients", &from_proxy(&secret)).await;
    let proof = proof(USER, &wrong);
    let refused = replaced(from_proxy(&secret), "authorization", &proof);
    send(&bff, "GET", "/api/clients", &refused).await;

    let text = String::from_utf8(log().0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("the proxy credential does not match"));
    for value in [&secret, &wrong, &proof, USER, EMAIL, "operators"] {
        assert!(
            !text.contains(value),
            "a value from the request is in the log"
        );
    }
}
