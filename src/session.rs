//! Stateless session cookies.
//!
//! After SSO succeeds, the SAML layer hands us a set of [`Claims`]; we mint them
//! into a compact, signed token and set it as a cookie. Every subsequent request
//! carries that cookie, we verify it, and the resulting `Claims` flow into
//! `policy::decide` exactly like an upstream Bearer token would.
//!
//! # Why this needs no new dependencies
//! The token is a **JWT signed HS256** — symmetric HMAC, because the same box both
//! mints and verifies it. `jsonwebtoken` is already a dependency, and HMAC
//! algorithms don't require its `rust_crypto` provider (that's only for the
//! public-key schemes). So the whole session layer is pure Rust, always compiled —
//! independent of the optional `saml` feature.
//!
//! # The revocation trade-off you chose
//! A stateless cookie can't be invalidated before it expires — there's no server
//! record to delete. We lean on a short TTL (`SESSION_TTL_SECS`) instead. If you
//! later need instant logout, this module is where a server-side store would slot in.

use actix_web::cookie::{Cookie, SameSite, time::Duration};
use chrono::Utc;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};

use crate::auth::jwt::Claims;

/// Mint a signed session token from claims, valid for `ttl_secs`. Overwrites
/// `iat`/`exp` so the caller doesn't have to compute them.
// Called by the SAML ACS route (cfg'd out in the base build) and the unit tests.
#[cfg_attr(not(feature = "saml"), allow(dead_code))]
pub fn mint(secret: &str, mut claims: Claims, ttl_secs: i64) -> Option<String> {
    let now = Utc::now().timestamp();
    claims.iat = now;
    claims.exp = now + ttl_secs;
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .ok()
}

/// Verify a session token's HMAC + expiry and return its claims. `None` on any
/// failure (bad signature, expired, malformed) — the caller treats that as simply
/// "no session", identical to no cookie at all.
///
/// Note we deliberately DON'T pin issuer/audience here the way the upstream EdDSA
/// path does: this token is one we just minted for ourselves, so signature+expiry
/// is the whole trust question. Audience/role gating happens later, in `policy`.
pub fn verify(secret: &str, token: &str) -> Option<Claims> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_aud = false;
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .ok()
    .map(|data| data.claims)
}

/// Build the `Set-Cookie` for a freshly-minted session token.
///
/// Security-relevant flags:
///   * `http_only`  — JS can't read it, blunting XSS token theft.
///   * `secure`     — sent only over HTTPS (set from config in prod; see caller).
///   * `SameSite::Lax` — REQUIRED for SSO: the assertion arrives via a top-level
///     POST redirect from Okta, and `Lax` still sends the cookie on that top-level
///     navigation, whereas `Strict` would drop it and loop the user back to login.
#[cfg_attr(not(feature = "saml"), allow(dead_code))]
pub fn build_cookie<'a>(name: &'a str, token: String, ttl_secs: i64, secure: bool) -> Cookie<'a> {
    Cookie::build(name, token)
        .path("/")
        .http_only(true)
        .secure(secure)
        .same_site(SameSite::Lax)
        .max_age(Duration::seconds(ttl_secs))
        .finish()
}

/// Build an expired, empty cookie to clear the session on logout.
#[cfg_attr(not(feature = "saml"), allow(dead_code))]
pub fn clear_cookie(name: &str) -> Cookie<'static> {
    Cookie::build(name.to_string(), "")
        .path("/")
        .http_only(true)
        .max_age(Duration::seconds(0))
        .finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "test-secret-that-is-sufficiently-long-0123456789";

    fn claims() -> Claims {
        Claims {
            sub: "user-42".into(),
            iss: "http://127.0.0.1:8080".into(),
            aud: "cdn-session".into(),
            iat: 0, // overwritten by mint
            exp: 0, // overwritten by mint
            role: "admin".into(),
            email: Some("a@b.test".into()),
            groups: vec!["Okta-Admins".into()],
        }
    }

    #[test]
    fn mint_then_verify_roundtrips_the_claims() {
        let token = mint(SECRET, claims(), 3600).expect("mint");
        let got = verify(SECRET, &token).expect("verify");
        // The identity-bearing fields must survive the roundtrip untouched — these
        // are exactly what policy::decide will gate on.
        assert_eq!(got.sub, "user-42");
        assert_eq!(got.role, "admin");
        assert_eq!(got.aud, "cdn-session");
        assert_eq!(got.email.as_deref(), Some("a@b.test"));
        assert_eq!(got.groups, vec!["Okta-Admins".to_string()]);
        // mint stamps a real validity window.
        assert!(got.exp > got.iat);
    }

    #[test]
    fn verify_rejects_expired_token() {
        // Negative TTL puts exp well in the past — beyond jsonwebtoken's default
        // 60s leeway — so it must fail closed.
        let token = mint(SECRET, claims(), -3600).expect("mint");
        assert!(verify(SECRET, &token).is_none());
    }

    #[test]
    fn verify_rejects_wrong_secret() {
        // A token signed by us but checked with a different key is a forgery from
        // this verifier's view — HMAC signature won't match.
        let token = mint(SECRET, claims(), 3600).expect("mint");
        assert!(verify("a-totally-different-secret-key-9876543210", &token).is_none());
    }

    #[test]
    fn verify_rejects_tampered_token() {
        let token = mint(SECRET, claims(), 3600).expect("mint");
        // Flip the final signature character; the HMAC no longer covers the payload.
        let mut bytes: Vec<char> = token.chars().collect();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == 'A' { 'B' } else { 'A' };
        let tampered: String = bytes.into_iter().collect();
        assert!(verify(SECRET, &tampered).is_none());
    }

    #[test]
    fn build_cookie_sets_security_flags() {
        let cookie = build_cookie("cdn_session", "tok".into(), 3600, true);
        assert_eq!(cookie.http_only(), Some(true)); // JS can't read it (XSS defense)
        assert_eq!(cookie.secure(), Some(true)); // HTTPS-only when asked
        assert_eq!(cookie.same_site(), Some(SameSite::Lax)); // REQUIRED for SSO POST-redirect
        assert_eq!(cookie.max_age(), Some(Duration::seconds(3600)));
        assert_eq!(cookie.path(), Some("/"));
    }

    #[test]
    fn build_cookie_can_omit_secure_for_local_http() {
        let cookie = build_cookie("cdn_session", "tok".into(), 3600, false);
        assert_eq!(cookie.secure(), Some(false));
    }

    #[test]
    fn clear_cookie_is_immediately_expired() {
        let cookie = clear_cookie("cdn_session");
        assert_eq!(cookie.value(), "");
        assert_eq!(cookie.max_age(), Some(Duration::seconds(0)));
    }
}
