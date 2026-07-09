//! JWT claims + verification (no minting).
//!
//! We verify what is *intrinsic* to a token — signature, expiry, issuer — and stop
//! there. Audience and role are decoded and handed to the policy layer, because in
//! a CDN *each site* decides which audiences/roles may see it. That's a deliberate
//! move of the allow-list decision out of this crypto layer and into `policy.rs`.

use jsonwebtoken::{Algorithm, Validation, decode};
use serde::{Deserialize, Serialize};

use crate::{auth::keys::VerifyKey, error::AppError};

/// The JWT payload. Mirrors the upstream auth server's claims so its tokens verify
/// here unchanged. We keep `aud` and `role` even though this layer ignores them —
/// the policy layer reads them off the returned `Claims`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// Subject — the user id the token is about.
    pub sub: String,
    /// Issuer — who minted it. Pinned against `Config::jwt_issuer`.
    pub iss: String,
    /// Audience — which client app the token is for. Checked by the policy layer.
    pub aud: String,
    /// Issued-at (Unix seconds).
    pub iat: i64,
    /// Expiry (Unix seconds). jsonwebtoken rejects once `now > exp`.
    pub exp: i64,
    /// Coarse role, checked by the policy layer for role allow-lists.
    #[serde(default)]
    pub role: String,

    /// Email of the subject, when known. Populated by the SAML attribute mapping
    /// (Okta typically asserts email as the NameID or an attribute); absent on bare
    /// upstream API tokens. Handy for email/domain allow-lists in `policy.rs`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,

    /// Group memberships asserted by the IdP (e.g. Okta groups). The SAML→Claims
    /// mapping usually derives `role` from these, but keeping the raw list lets a
    /// policy match on a group directly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

/// Verify a token's signature, expiry, and issuer. Returns the decoded [`Claims`]
/// so the policy layer can apply per-site audience/role rules.
///
/// Note what we do NOT do here vs. gdc: we `validate_aud = false`. gdc pins the
/// audience to its registered app set at this layer; the CDN pushes that check into
/// policy so a single site can be scoped to a subset of audiences.
pub fn verify(key: &VerifyKey, token: &str, issuer: &str) -> Result<Claims, AppError> {
    // Pin the algorithm to EdDSA — this prevents algorithm-confusion attacks
    // (e.g. a forged `alg: HS256` token verified against our public key as an HMAC
    // secret). `validate_exp` is on by default for the algorithm.
    let mut validation = Validation::new(Algorithm::EdDSA);
    validation.set_issuer(&[issuer]);
    // Audience is a per-site policy concern, not a token-layer one. Turn off the
    // built-in aud check so `decode` doesn't reject a token whose aud is valid for
    // *some other* site this CDN also serves.
    validation.validate_aud = false;

    match decode::<Claims>(token, &key.decoding, &validation) {
        Ok(data) => Ok(data.claims),
        Err(e) => {
            // Collapse the specific reason (expired, bad sig, wrong iss…) into one
            // opaque 401 so we don't help an attacker probe *why* — but log detail.
            tracing::debug!(error = %e, "JWT verification failed");
            Err(AppError::Unauthorized)
        }
    }
}

/// Pull the raw token from an `Authorization: Bearer <token>` header, if present
/// and well-formed. `None` for every "no usable credential" case — the caller
/// decides whether that's fatal (private site) or fine (public site).
pub fn bearer_token(req: &actix_web::HttpRequest) -> Option<String> {
    let value = req.headers().get(actix_web::http::header::AUTHORIZATION)?;
    let as_str = value.to_str().ok()?;
    let token = as_str.strip_prefix("Bearer ")?;
    Some(token.trim().to_string())
}

#[cfg(test)]
mod tests {
    use actix_web::test::TestRequest;
    use jsonwebtoken::{DecodingKey, EncodingKey, Header, encode};

    use super::*;
    use crate::auth::keys::VerifyKey;

    // ── Throwaway Ed25519 test keypair (generated for tests only, never a real key) ─
    const TEST_PRIV_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
        MC4CAQAwBQYDK2VwBCIEIK4/5afuID1OB06PwFA1JXmw4FtH8hhn3Ht5k7YwZlJH\n\
        -----END PRIVATE KEY-----\n";
    const TEST_PUB_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
        MCowBQYDK2VwAyEAMyNWEMsLE8qCBLn5/C8C/zAFib81dIOf1RNcY75o9B4=\n\
        -----END PUBLIC KEY-----\n";

    const ISSUER: &str = "https://issuer.test";

    fn verify_key() -> VerifyKey {
        VerifyKey {
            decoding: DecodingKey::from_ed_pem(TEST_PUB_PEM.as_bytes()).unwrap(),
        }
    }

    fn claims(exp: i64) -> Claims {
        Claims {
            sub: "user-7".into(),
            iss: ISSUER.into(),
            aud: "some-app".into(),
            iat: 0,
            exp,
            role: "user".into(),
            email: None,
            groups: vec![],
        }
    }

    /// Sign a token with the test private key using the given algorithm/key — lets us
    /// forge both legitimate EdDSA tokens and an attacker's HS256 token.
    fn sign(alg: Algorithm, key: &EncodingKey, exp: i64) -> String {
        encode(&Header::new(alg), &claims(exp), key).unwrap()
    }

    // ── bearer_token extraction ─────────────────────────────────────────────────

    #[test]
    fn bearer_token_extracts_the_credential() {
        let req = TestRequest::default()
            .insert_header(("Authorization", "Bearer abc.def.ghi"))
            .to_http_request();
        assert_eq!(bearer_token(&req).as_deref(), Some("abc.def.ghi"));
    }

    #[test]
    fn bearer_token_none_without_header_or_wrong_scheme() {
        let none = TestRequest::default().to_http_request();
        assert_eq!(bearer_token(&none), None);
        // A non-Bearer scheme is not our credential.
        let basic = TestRequest::default()
            .insert_header(("Authorization", "Basic dXNlcjpwYXNz"))
            .to_http_request();
        assert_eq!(bearer_token(&basic), None);
    }

    // ── verify: signature + expiry + issuer, and the algorithm-confusion guard ──

    #[test]
    fn verify_accepts_a_valid_eddsa_token() {
        let signer = EncodingKey::from_ed_pem(TEST_PRIV_PEM.as_bytes()).unwrap();
        let token = sign(Algorithm::EdDSA, &signer, 4_102_444_800); // exp in 2100
        let got = verify(&verify_key(), &token, ISSUER).expect("valid token verifies");
        assert_eq!(got.sub, "user-7");
    }

    #[test]
    fn verify_rejects_expired_token() {
        let signer = EncodingKey::from_ed_pem(TEST_PRIV_PEM.as_bytes()).unwrap();
        let token = sign(Algorithm::EdDSA, &signer, 100); // exp in 1970
        assert!(matches!(
            verify(&verify_key(), &token, ISSUER),
            Err(AppError::Unauthorized)
        ));
    }

    #[test]
    fn verify_rejects_wrong_issuer() {
        let signer = EncodingKey::from_ed_pem(TEST_PRIV_PEM.as_bytes()).unwrap();
        let token = sign(Algorithm::EdDSA, &signer, 4_102_444_800);
        // Same signature, but we pin a different expected issuer → reject.
        assert!(matches!(
            verify(&verify_key(), &token, "https://someone-else.test"),
            Err(AppError::Unauthorized)
        ));
    }

    /// The attack `verify()` guards against: an attacker who knows our PUBLIC key
    /// crafts an `alg: HS256` token, signing it with the public key bytes as the HMAC
    /// secret. A verifier that trusted the token's own `alg` header would accept it.
    /// Because `verify()` PINS `Algorithm::EdDSA`, the forgery must be rejected.
    #[test]
    fn verify_rejects_algorithm_confusion_forgery() {
        let forger = EncodingKey::from_secret(TEST_PUB_PEM.as_bytes());
        let forged = sign(Algorithm::HS256, &forger, 4_102_444_800);
        assert!(matches!(
            verify(&verify_key(), &forged, ISSUER),
            Err(AppError::Unauthorized)
        ));
    }
}
