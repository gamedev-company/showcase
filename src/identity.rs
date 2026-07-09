//! Mapping an authenticated SSO identity onto policy [`Claims`].
//!
//! # Why this lives outside `saml/`
//! The `saml/` module is `#[cfg(feature = "saml")]` and binds native libraries
//! (`xmlsec1`/`libxml2`), so it can't even compile on a box without them. But the
//! *decision* an SSO login encodes — "which IdP groups make you an admin, and what
//! audience does a session carry" — is pure data-shuffling with no samael dependency.
//! Keeping it here means that policy is ALWAYS compiled and unit-tested, and
//! `saml/claims.rs` shrinks to a thin adapter: it does the samael-specific work of
//! pulling values out of an `Assertion`, then hands the plain strings to us.
//!
//! # The semantics encoded here (confirmed for this deployment)
//! * **Single coarse role.** A user collapses to exactly ONE `role`, matched by the
//!   policy layer's `allow_roles`. Membership in any configured admin group ⇒
//!   [`ROLE_ADMIN`]; everyone else ⇒ [`ROLE_USER`].
//! * **Fixed session audience.** A CDN session isn't scoped to one upstream app, so
//!   every session carries the synthetic [`SESSION_AUDIENCE`]. Sites that want to
//!   distinguish SSO sessions from upstream Bearer tokens list it in
//!   `allow_audiences`; most gate on role alone and leave audiences empty.

use crate::auth::jwt::Claims;

/// The audience stamped on every CDN-minted session cookie.
pub const SESSION_AUDIENCE: &str = "cdn-session";

/// The two coarse roles the single-role model collapses to. Extend here (and in the
/// admin-group check below) if a deployment needs finer tiers.
pub const ROLE_ADMIN: &str = "admin";
pub const ROLE_USER: &str = "user";

/// Collapse a user's IdP groups into ONE coarse role. A user in ANY of `admin_groups`
/// becomes [`ROLE_ADMIN`]; everyone else [`ROLE_USER`].
///
/// With `admin_groups` empty NO ONE is an admin — deliberately fail-closed: an
/// admin-gated site (`allow_roles = ["admin"]`) then admits nobody until the operator
/// names the admin group(s), matching the deny-all posture of the policy layer.
// Consumed only by `saml/claims.rs` (the ACS route), which is cfg'd out in the base
// build; the unit tests exercise it directly.
#[cfg_attr(not(feature = "saml"), allow(dead_code))]
pub fn role_for_groups(groups: &[String], admin_groups: &[String]) -> String {
    let is_admin = groups
        .iter()
        .any(|g| admin_groups.iter().any(|admin| admin == g));
    if is_admin { ROLE_ADMIN } else { ROLE_USER }.to_string()
}

/// Build the session [`Claims`] for an authenticated SSO identity. `iat`/`exp` are
/// left `0` — `session::mint` stamps the real validity window when it signs the token.
///
/// `subject` is the stable user id (Okta's NameID, usually the email); `email` is
/// carried through for email/domain allow-lists a policy might add later.
#[cfg_attr(not(feature = "saml"), allow(dead_code))]
pub fn claims_for_identity(
    subject: Option<String>,
    email: Option<String>,
    groups: Vec<String>,
    admin_groups: &[String],
    issuer: &str,
) -> Claims {
    let role = role_for_groups(&groups, admin_groups);
    Claims {
        // Prefer an explicit subject; fall back to email so `sub` is never empty when
        // the IdP asserts one but not the other.
        sub: subject.or_else(|| email.clone()).unwrap_or_default(),
        iss: issuer.to_string(),
        aud: SESSION_AUDIENCE.to_string(),
        iat: 0,
        exp: 0,
        role,
        email,
        groups,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn role_is_admin_when_in_any_admin_group() {
        let groups = v(&["Everyone", "Platform-Admins"]);
        let admin = v(&["Platform-Admins", "Security"]);
        assert_eq!(role_for_groups(&groups, &admin), ROLE_ADMIN);
    }

    #[test]
    fn role_is_user_without_an_admin_group() {
        let groups = v(&["Everyone", "Engineering"]);
        let admin = v(&["Platform-Admins"]);
        assert_eq!(role_for_groups(&groups, &admin), ROLE_USER);
    }

    #[test]
    fn empty_admin_groups_makes_everyone_a_user() {
        // Fail-closed: no configured admin group ⇒ nobody is admin, even a user whose
        // groups look admin-ish.
        let groups = v(&["Admins", "Root"]);
        assert_eq!(role_for_groups(&groups, &[]), ROLE_USER);
    }

    #[test]
    fn claims_stamp_session_audience_and_derived_role() {
        let claims = claims_for_identity(
            Some("alice@corp.test".into()),
            Some("alice@corp.test".into()),
            v(&["Platform-Admins"]),
            &v(&["Platform-Admins"]),
            "https://cdn.test",
        );
        assert_eq!(claims.sub, "alice@corp.test");
        assert_eq!(claims.aud, SESSION_AUDIENCE);
        assert_eq!(claims.role, ROLE_ADMIN);
        assert_eq!(claims.iss, "https://cdn.test");
        // mint fills these in; identity leaves them zeroed.
        assert_eq!((claims.iat, claims.exp), (0, 0));
    }

    #[test]
    fn subject_falls_back_to_email_when_missing() {
        let claims = claims_for_identity(
            None,
            Some("bob@corp.test".into()),
            vec![],
            &[],
            "https://cdn.test",
        );
        assert_eq!(claims.sub, "bob@corp.test");
        assert_eq!(claims.role, ROLE_USER);
    }
}
