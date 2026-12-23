// SPDX-License-Identifier: Apache-2.0
//! The signed-in user, as established by oauth2-proxy.
//!
//! oauth2-proxy sends the user in `X-Forwarded-User`, `-Email` and `-Groups`.
//! Anyone who reaches this service can send the same headers, so they count
//! only together with a secret that oauth2-proxy and this service share. With
//! `--basic-auth-password`, oauth2-proxy adds
//! `Authorization: Basic base64(<user>:<secret>)`, which proves both the
//! sender and the user.
//!
//! [`establish`] is the only code that reads these headers. It removes them
//! from the request, and handlers get the checked [`Identity`] instead.

use std::sync::Arc;

use axum::{
    extract::{Request, State},
    http::{header::AUTHORIZATION, HeaderMap, HeaderName, HeaderValue, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

/// Environment variable with the secret shared with oauth2-proxy.
pub const SECRET_VAR: &str = "UI_PROXY_SECRET";

/// The documented command makes 64 characters. A client can test guesses
/// against this service, so a short secret is refused.
const MIN_SECRET_LEN: usize = 32;

const USER: HeaderName = HeaderName::from_static("x-forwarded-user");
const EMAIL: HeaderName = HeaderName::from_static("x-forwarded-email");
const GROUPS: HeaderName = HeaderName::from_static("x-forwarded-groups");

/// The names the management API reads. A client can send them through
/// oauth2-proxy, so they are never read here.
pub const API_USER: HeaderName = HeaderName::from_static("x-auth-request-user");
pub const API_EMAIL: HeaderName = HeaderName::from_static("x-auth-request-email");
pub const API_GROUPS: HeaderName = HeaderName::from_static("x-auth-request-groups");

/// A user that oauth2-proxy vouched for.
#[derive(Clone)]
pub struct Identity {
    pub user: HeaderValue,
    pub email: HeaderValue,
    /// Comma-separated. `None` if the proxy sent no groups: the management
    /// API then counts a condition on a group against the caller.
    pub groups: Option<HeaderValue>,
}

/// The secret shared with oauth2-proxy, if one is configured. It has no
/// `Debug`, so that it cannot get into a log.
#[derive(Clone)]
pub struct ProxySecret(Option<Arc<Zeroizing<String>>>);

impl ProxySecret {
    /// A blank value is no secret: an unset key in a manifest must not turn
    /// into a secret that everybody knows.
    pub fn new(value: Option<String>) -> anyhow::Result<Self> {
        let value = value.map(Zeroizing::new);
        let value = value.filter(|v| !v.trim().is_empty());
        if value
            .as_ref()
            .is_some_and(|v| v.trim().len() < MIN_SECRET_LEN)
        {
            anyhow::bail!("{SECRET_VAR} is shorter than {MIN_SECRET_LEN} characters");
        }
        Ok(ProxySecret(value.map(Arc::new)))
    }

    pub fn from_env() -> anyhow::Result<Self> {
        match std::env::var(SECRET_VAR) {
            Ok(value) => Self::new(Some(value)),
            Err(std::env::VarError::NotPresent) => Self::new(None),
            // The error itself contains the value.
            Err(std::env::VarError::NotUnicode(_)) => anyhow::bail!("{SECRET_VAR} is not UTF-8"),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.0.is_some()
    }
}

/// The value of a header that occurs once, is not empty and is visible ASCII.
/// The management API ignores other values.
fn single<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<(&'a HeaderValue, &'a str)> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().filter(|_| values.next().is_none())?;
    let text = value.to_str().ok().filter(|t| !t.trim().is_empty())?;
    Some((value, text))
}

/// The identity in `headers`, or why there is none. The reason names no value.
fn verify(headers: &HeaderMap, secret: &str) -> Result<Identity, &'static str> {
    let (user, user_text) = single(headers, &USER).ok_or("no single usable user header")?;
    let (_, sent) = single(headers, &AUTHORIZATION).ok_or("no single proxy credential")?;
    let plain = Zeroizing::new(format!("{user_text}:{secret}"));
    let expected = Zeroizing::new(format!(
        "Basic {}",
        *Zeroizing::new(STANDARD.encode(plain.as_bytes()))
    ));
    if !bool::from(sent.as_bytes().ct_eq(expected.as_bytes())) {
        return Err("the proxy credential does not match");
    }
    // oauth2-proxy joins repeated headers with a comma.
    let (email, _) = single(headers, &EMAIL)
        .filter(|(_, text)| !text.contains(','))
        .ok_or("no single usable email header")?;
    let mut groups = headers.get_all(GROUPS).iter();
    let group_list = groups.next().cloned();
    if groups.next().is_some() {
        return Err("several groups headers");
    }
    Ok(Identity {
        user: user.clone(),
        email: email.clone(),
        groups: group_list,
    })
}

/// Middleware for the whole API: replaces the identity headers by a checked
/// [`Identity`] in the request extensions. With a secret, a request without a
/// valid identity gets `401`. Without one, no request has an identity.
pub async fn establish(
    State(secret): State<ProxySecret>,
    mut req: Request,
    next: Next,
) -> Response {
    let checked = secret.0.as_ref().map(|s| verify(req.headers(), s));
    for name in [
        AUTHORIZATION,
        USER,
        EMAIL,
        GROUPS,
        API_USER,
        API_EMAIL,
        API_GROUPS,
    ] {
        req.headers_mut().remove(name);
    }
    match checked {
        Some(Ok(identity)) => {
            req.extensions_mut().insert(identity);
        }
        Some(Err(reason)) => {
            tracing::warn!(reason, "API request refused: no identity from oauth2-proxy");
            return (StatusCode::UNAUTHORIZED, "no identity from oauth2-proxy").into_response();
        }
        None => {}
    }
    next.run(req).await
}
