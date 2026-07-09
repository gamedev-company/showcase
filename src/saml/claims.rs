//! Turn a validated SAML assertion into our [`Claims`].
//!
//! This is the seam between "Okta says who you are" and "the policy layer decides
//! what you can see". Two steps:
//!   * `extract()` — the samael-specific mechanical part: pull the NameID and
//!     attribute values out of the assertion into a plain [`Extracted`].
//!   * `map_to_claims()` — a thin adapter that reads the `groups` attribute and hands
//!     the plain strings to `identity::claims_for_identity`, which owns the actual
//!     group→role / audience POLICY. That policy lives OUTSIDE this samael-gated
//!     module precisely so it stays compiled and unit-tested on boxes without
//!     `xmlsec1` (see `identity.rs`).

use std::collections::HashMap;

use samael::schema::Assertion;

use crate::auth::jwt::Claims;

/// Flattened view of an assertion: the NameID plus every attribute as name → values.
pub struct Extracted {
    /// The SAML NameID — with Okta this is typically the user's email.
    pub name_id: Option<String>,
    /// All attribute statements flattened: attribute name → list of string values.
    /// Okta group membership usually arrives as a multi-valued `groups` attribute.
    pub attributes: HashMap<String, Vec<String>>,
}

/// Pull the NameID and attributes out of a validated assertion. Pure mechanical
/// extraction — no policy decisions here.
pub fn extract(assertion: &Assertion) -> Extracted {
    let name_id = assertion
        .subject
        .as_ref()
        .and_then(|s| s.name_id.as_ref())
        .map(|n| n.value.clone());

    let mut attributes: HashMap<String, Vec<String>> = HashMap::new();
    for stmt in assertion.attribute_statements.iter().flatten() {
        for attr in &stmt.attributes {
            let key = attr.name.clone().or_else(|| attr.friendly_name.clone());
            if let Some(key) = key {
                let values = attr
                    .values
                    .iter()
                    .filter_map(|v| v.value.clone())
                    .collect::<Vec<_>>();
                attributes.entry(key).or_default().extend(values);
            }
        }
    }

    Extracted {
        name_id,
        attributes,
    }
}

/// Map an authenticated Okta user onto the `Claims` the policy layer consumes.
///
/// Adapter only: it reads the Okta `groups` attribute, then delegates every policy
/// decision (group→role collapse, session audience) to `identity::claims_for_identity`
/// with the deployment's `admin_groups` (from `SAML_ADMIN_GROUPS`). `iat`/`exp` are
/// stamped later by `session::mint`.
///
/// If your Okta app names the group attribute something other than `"groups"` (some
/// orgs use a URN), change the attribute key below — that's the only Okta-specific
/// knob left here.
pub fn map_to_claims(ex: &Extracted, issuer: &str, admin_groups: &[String]) -> Claims {
    let groups = ex.attributes.get("groups").cloned().unwrap_or_default();
    crate::identity::claims_for_identity(
        ex.name_id.clone(), // subject — Okta NameID (usually the email)
        ex.name_id.clone(), // email
        groups,
        admin_groups,
        issuer,
    )
}
