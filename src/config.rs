//! Application configuration — parsed once, at the edge, into a typed `Config`.
//!
//! Same discipline as gdc: read every `env::var` here at startup so a typo fails
//! loudly on boot, not lazily deep in a request. New vs. gdc: no database/token-TTL
//! knobs (the CDN issues nothing), but two access-control additions —
//! `jwt_public_key_path` (verify-only key) and `policy_path` (the site manifest).

use std::env;

/// Immutable, validated configuration shared across every worker thread.
#[derive(Debug, Clone)]
pub struct Config {
    /// Where the HTTP server listens, e.g. `127.0.0.1:8080`.
    pub bind_addr: String,

    /// Grace period (seconds) for in-flight requests to finish after SIGINT/SIGTERM
    /// before workers are forced down. actix installs the signal handlers itself; this
    /// just makes the window explicit and tunable for orchestrators (e.g. keep it under
    /// the platform's kill grace so a `docker stop` drains cleanly). Default 30.
    pub shutdown_timeout_secs: u64,

    /// Emit an HSTS (`Strict-Transport-Security`) response header. Off by default
    /// because it's a browser-side COMMITMENT (once seen, the browser refuses plain
    /// HTTP to this host for the max-age) — only enable when the CDN is reliably served
    /// over HTTPS. Parsed from `SECURITY_HSTS`. The other security headers (nosniff,
    /// frame-options, referrer-policy) are always on; they carry no such risk.
    pub security_hsts: bool,

    /// Apex domain used to extract a subdomain from `Host`, e.g. `example.com`
    /// so `docs.example.com` → site `docs`. `.localhost` is always also accepted
    /// for dev (Chrome/Firefox resolve `*.localhost` to 127.0.0.1 with no setup).
    pub base_domain: String,

    /// Filesystem root holding one directory per site (`<sites_dir>/<name>/dist`).
    pub sites_dir: String,

    /// Which site to serve for the apex domain or an unknown/invalid subdomain.
    pub default_site: String,

    /// Path to the issuer's **public** key (PEM, SPKI Ed25519). Verify-only: this
    /// is how the CDN checks tokens minted by the upstream auth server without ever
    /// holding a secret. `None` disables auth entirely — every site is then public,
    /// and any `access = "private"` policy fails closed (see `policy::decide`).
    pub jwt_public_key_path: Option<String>,

    /// Expected `iss` claim — the auth server's public origin, e.g.
    /// `https://gamedev.company`. A token whose issuer differs is rejected.
    pub jwt_issuer: String,

    /// Path to the per-site access-control manifest (TOML). Absent ⇒ every site is
    /// public (the manifest is the ONLY place a site becomes gated).
    pub policy_path: Option<String>,

    /// Secret used to sign (HS256) the stateless session cookie minted after SSO.
    /// `None` ⇒ sessions can't be issued/verified (so SSO is effectively off even
    /// if the `saml` feature is compiled in). Must be long + random in production.
    pub session_secret: Option<String>,

    /// Session cookie lifetime in seconds. Since a stateless cookie can't be revoked
    /// before it expires, keep this short (default 8h — one working session).
    // Consumed only by the session mint path, which the SAML routes drive.
    #[cfg_attr(not(feature = "saml"), allow(dead_code))]
    pub session_ttl_secs: i64,

    /// Name of the session cookie. Exposed so it can be namespaced per deployment.
    pub session_cookie_name: String,

    /// Explicit override for the session cookie's `Secure` flag. `None` ⇒ infer from
    /// whether `jwt_issuer` is HTTPS (the historical heuristic). Set this to `true`
    /// when a TLS-terminating proxy sits in front of the CDN: the app then sees plain
    /// HTTP (so the heuristic would wrongly drop `Secure`) even though the browser is
    /// on HTTPS. Parsed from `SESSION_COOKIE_SECURE` (`true`/`false`/`1`/`0`).
    pub session_cookie_secure: Option<bool>,

    /// Single, global Okta IdP + this CDN's SP identity. See [`SamlConfig`]. Always
    /// parsed (cheap); only *consumed* when the `saml` feature is enabled.
    #[cfg_attr(not(feature = "saml"), allow(dead_code))]
    pub saml: SamlConfig,
}

/// SAML Service-Provider + IdP wiring for the single global Okta org.
///
/// You configure the IdP by pointing `idp_metadata_path` at the metadata XML Okta
/// publishes for your app (it carries Okta's signing certificate, which validates
/// every assertion) and `idp_sso_url` at Okta's SSO endpoint (where the browser is
/// sent to log in). The SP half (`sp_entity_id`, `acs_url`) is what you register
/// back into Okta so it knows who we are and where to POST the assertion.
// Every field here is consumed only by `saml/sp.rs`, which is cfg'd out in the base
// build — so the whole struct reads as dead code until `--features saml`.
#[cfg_attr(not(feature = "saml"), allow(dead_code))]
#[derive(Debug, Clone, Default)]
pub struct SamlConfig {
    /// The SP's entity id / audience — a stable URI identifying this CDN to Okta,
    /// e.g. `https://example.com`. Must match the "Audience URI (SP Entity ID)" you
    /// set in the Okta app.
    pub sp_entity_id: String,

    /// Assertion Consumer Service URL — where Okta POSTs the SAML response. Must be
    /// the public URL of our `/saml/acs` route, e.g. `https://example.com/saml/acs`,
    /// and must match the "Single sign-on URL" in Okta.
    pub acs_url: String,

    /// Optional Single-Logout URL (`/saml/logout`).
    pub slo_url: Option<String>,

    /// Path to the IdP metadata XML downloaded from Okta (contains Okta's signing
    /// cert). This is how the SP knows which public key validates assertions.
    pub idp_metadata_path: Option<String>,

    /// Okta's SSO endpoint for the HTTP-Redirect binding — where `/saml/login` sends
    /// the browser with the AuthnRequest.
    pub idp_sso_url: Option<String>,

    /// PEM paths for the SP's own RSA keypair (used to sign AuthnRequests and, if
    /// enabled, decrypt assertions). Okta often accepts unsigned requests, but samael
    /// requires a keypair to build the SP — generate one (see README).
    pub sp_private_key_path: Option<String>,
    pub sp_cert_path: Option<String>,

    /// IdP group names that grant the `admin` role. A user asserted in ANY of these
    /// collapses to role `admin` (see `identity::role_for_groups`); everyone else is
    /// `user`. Empty ⇒ nobody is admin (fail-closed). Parsed from a comma-separated
    /// `SAML_ADMIN_GROUPS`.
    pub admin_groups: Vec<String>,
}

impl Config {
    /// Load configuration from the process environment. Optional vars default so
    /// local dev is zero-config; there are no *required* vars for a public CDN.
    pub fn from_env() -> Self {
        let optional = |key: &str, default: &str| -> String {
            env::var(key).unwrap_or_else(|_| default.into())
        };

        Config {
            bind_addr: optional("BIND_ADDR", "127.0.0.1:8080"),
            shutdown_timeout_secs: env::var("SHUTDOWN_TIMEOUT_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(30),
            security_hsts: env::var("SECURITY_HSTS")
                .ok()
                .and_then(|v| parse_bool(&v))
                .unwrap_or(false),
            base_domain: optional("BASE_DOMAIN", "example.com"),
            sites_dir: optional("SITES_DIR", "sites"),
            default_site: optional("DEFAULT_SITE", "www"),
            jwt_public_key_path: env::var("JWT_PUBLIC_KEY_PATH").ok(),
            jwt_issuer: optional("JWT_ISSUER", "http://127.0.0.1:8080"),
            policy_path: env::var("POLICY_PATH").ok(),
            session_secret: env::var("SESSION_SECRET").ok(),
            session_ttl_secs: env::var("SESSION_TTL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(8 * 60 * 60),
            session_cookie_name: optional("SESSION_COOKIE_NAME", "cdn_session"),
            session_cookie_secure: env::var("SESSION_COOKIE_SECURE")
                .ok()
                .and_then(|v| parse_bool(&v)),
            saml: SamlConfig {
                sp_entity_id: optional("SAML_SP_ENTITY_ID", "http://127.0.0.1:8080"),
                acs_url: optional("SAML_ACS_URL", "http://127.0.0.1:8080/saml/acs"),
                slo_url: env::var("SAML_SLO_URL").ok(),
                idp_metadata_path: env::var("SAML_IDP_METADATA_PATH").ok(),
                idp_sso_url: env::var("SAML_IDP_SSO_URL").ok(),
                sp_private_key_path: env::var("SAML_SP_PRIVATE_KEY_PATH").ok(),
                sp_cert_path: env::var("SAML_SP_CERT_PATH").ok(),
                admin_groups: parse_csv(env::var("SAML_ADMIN_GROUPS").ok().as_deref()),
            },
        }
    }

    /// Whether the session cookie should carry the `Secure` flag. Uses the explicit
    /// `session_cookie_secure` override when set; otherwise falls back to "issuer is
    /// HTTPS" so a plain-HTTP local dev run still works without configuration.
    // Consumed only by the SAML ACS route (cfg'd out in the base build); unit-tested here.
    #[cfg_attr(not(feature = "saml"), allow(dead_code))]
    pub fn cookie_secure(&self) -> bool {
        self.session_cookie_secure
            .unwrap_or_else(|| self.jwt_issuer.starts_with("https://"))
    }
}

/// Split a comma-separated env value into trimmed, non-empty items. `None`/empty ⇒
/// empty vec (so an unset `SAML_ADMIN_GROUPS` means "no admin groups", fail-closed).
fn parse_csv(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Parse a permissive boolean env value. `None` on anything unrecognized so a typo
/// falls back to the default rather than silently meaning `false`.
fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_csv_trims_and_drops_empties() {
        assert_eq!(
            parse_csv(Some(" Admins , Security ,, ")),
            vec!["Admins".to_string(), "Security".to_string()]
        );
    }

    #[test]
    fn parse_csv_none_or_empty_is_empty() {
        assert!(parse_csv(None).is_empty());
        assert!(parse_csv(Some("")).is_empty());
        assert!(parse_csv(Some("   ")).is_empty());
    }

    #[test]
    fn parse_bool_accepts_common_spellings_and_rejects_junk() {
        for t in ["true", "1", "YES", " on "] {
            assert_eq!(parse_bool(t), Some(true), "{t:?}");
        }
        for f in ["false", "0", "No", "OFF"] {
            assert_eq!(parse_bool(f), Some(false), "{f:?}");
        }
        // Unrecognized ⇒ None (fall back to default, don't guess).
        assert_eq!(parse_bool("maybe"), None);
        assert_eq!(parse_bool(""), None);
    }

    /// Build a Config with only the two fields `cookie_secure()` reads set; the rest
    /// are placeholders.
    fn cfg(issuer: &str, override_secure: Option<bool>) -> Config {
        Config {
            bind_addr: String::new(),
            shutdown_timeout_secs: 30,
            security_hsts: false,
            base_domain: String::new(),
            sites_dir: String::new(),
            default_site: String::new(),
            jwt_public_key_path: None,
            jwt_issuer: issuer.into(),
            policy_path: None,
            session_secret: None,
            session_ttl_secs: 0,
            session_cookie_name: String::new(),
            session_cookie_secure: override_secure,
            saml: SamlConfig::default(),
        }
    }

    #[test]
    fn cookie_secure_falls_back_to_issuer_scheme() {
        // No override → infer from issuer scheme.
        assert!(cfg("https://cdn.example.com", None).cookie_secure());
        assert!(!cfg("http://127.0.0.1:8080", None).cookie_secure());
    }

    #[test]
    fn cookie_secure_override_wins_over_scheme() {
        // The proxy case: app sees http issuer but we force Secure on.
        assert!(cfg("http://127.0.0.1:8080", Some(true)).cookie_secure());
        // And the inverse override is honored too.
        assert!(!cfg("https://cdn.example.com", Some(false)).cookie_secure());
    }
}
