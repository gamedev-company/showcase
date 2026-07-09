//! SAML 2.0 Service Provider (Okta SSO front door).
//!
//! Compiled only under `--features saml`. This is the ONLY part of the CDN that
//! depends on `samael` (and thus the native `xmlsec1`/`libxml2`/`openssl` stack).
//! It is touched at exactly two request moments — `/saml/login` (send the browser
//! to Okta) and `/saml/acs` (consume Okta's assertion) — after which a plain HMAC
//! session cookie (see [`crate::session`]) carries every further request. So the
//! heavy crypto lives entirely at the login boundary, off the serving hot path.
//!
//! ⚠️ BUILD STATUS: this module has not been compiled — the dev machine lacks the
//! native deps. The `samael` calls below follow the 0.0.22 API as documented, but
//! a few exact names (metadata parse fn, AuthnRequest redirect helper) should be
//! confirmed by the first `cargo build --features saml` once xmlsec1 is installed.

pub mod claims;
pub mod routes;
pub mod sp;

pub use sp::SamlSp;
