//! Per-site access control — the extensible heart of the CDN.
//!
//! gdc gates *endpoints* with extractor types (`AuthUser`, `AdminUser`). A CDN
//! instead gates *sites* (and, later, paths within a site) with a data-driven
//! manifest so an operator can change who-can-see-what by editing `sites.toml` —
//! no recompile. This module owns:
//!   1. the manifest schema (`SitePolicy` and friends), designed to GROW, and
//!   2. `decide()`, the single chokepoint every request passes through after its
//!      site is resolved and its token (if any) verified.
//!
//! Everything the roadmap calls for — audience allow-lists, role allow-lists,
//! per-path routing restrictions, later IP allow-lists / rate limits — is expressed
//! as more fields here and more checks in `authorize()`, without touching the
//! serving code in `assets.rs`.

use std::collections::HashMap;

use serde::Deserialize;

use crate::auth::jwt::Claims;

/// The whole manifest: `sites.<name>` → its policy. Loaded once at startup.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SitePolicies {
    #[serde(default)]
    pub sites: HashMap<String, SitePolicy>,
}

impl SitePolicies {
    /// Parse the TOML manifest at `path`. A missing manifest is not an error — it
    /// means "no site is gated" (every lookup returns the default = public).
    pub fn load(path: Option<&str>) -> Result<Self, String> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let raw = match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::warn!(path, "policy manifest not found — all sites public");
                return Ok(Self::default());
            }
            Err(e) => return Err(format!("reading {path}: {e}")),
        };
        toml::from_str(&raw).map_err(|e| format!("parsing {path}: {e}"))
    }

    /// The policy for a site. Unlisted sites get the default policy (public).
    pub fn for_site(&self, site: &str) -> SitePolicy {
        self.sites.get(site).cloned().unwrap_or_default()
    }
}

/// How a single site is gated. `#[serde(default)]` on every field means a site can
/// declare only what it needs (`access = "private"` alone is valid).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SitePolicy {
    /// Public (open) or Private (a verified token is the price of entry).
    #[serde(default)]
    pub access: Access,

    /// Allow-list dimension #1: token `aud` values permitted for this site. Empty
    /// means "unconstrained on audience" (see `matches_lists`); on a *private* site
    /// with `allow_roles` also empty it means deny-all.
    #[serde(default)]
    pub allow_audiences: Vec<String>,

    /// Allow-list dimension #2: token `role` values permitted for this site. Matched
    /// against the caller's single coarse `role`.
    #[serde(default)]
    pub allow_roles: Vec<String>,

    /// Routing restrictions: extra rules that apply only to matching path prefixes
    /// (e.g. lock `/admin/*` to role `superadmin` even on an otherwise-open site).
    /// Evaluated most-specific-first is a choice you'll make in `authorize`.
    #[serde(default)]
    pub routes: Vec<RouteRule>,

    /// Single-page-app fallback. When `true`, a request for a non-existent
    /// extension-less path (a client route like `/dashboard`) is answered with the
    /// site's `index.html` so the JS router can handle it. Defaults to `false`
    /// (strict): every miss 404s, which is correct for content/docs sites and means a
    /// missing asset never masquerades as a 200 HTML page. SPA sites opt in.
    #[serde(default)]
    pub spa: bool,
}

/// A path-scoped restriction layered on top of the site-wide policy.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RouteRule {
    /// Path prefix this rule applies to, e.g. `/admin`. Matched against the
    /// request path (already normalized, leading `/`).
    pub prefix: String,
    /// Force these paths private even if the site is public.
    #[serde(default)]
    pub require_auth: bool,
    /// Narrow the allowed audiences for this prefix.
    #[serde(default)]
    pub allow_audiences: Vec<String>,
    /// Narrow the allowed roles for this prefix.
    #[serde(default)]
    pub allow_roles: Vec<String>,
}

/// Access mode for a site. Defaults to `Public` so an unlisted or partially-listed
/// site is open, never accidentally locked out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    #[default]
    Public,
    Private,
}

/// What the caller knows about a request when asking `decide()`.
pub struct RequestCtx<'a> {
    /// Normalized request path, always leading `/` (e.g. `/`, `/assets/app.js`).
    pub path: &'a str,
    /// The verified token claims, if a valid Bearer token was presented. `None`
    /// means either no token or a token that failed verification — from the policy
    /// layer's view those are the same "unauthenticated" state.
    pub claims: Option<&'a Claims>,
}

/// The outcome of a policy decision. `assets.rs` maps each to serve-or-`AppError`.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// Serve the requested file / SPA fallback.
    Allow,
    /// No usable credential where one was required → 401.
    Unauthorized,
    /// A valid credential that fails an allow-list / route rule → 403.
    Forbidden,
}

/// THE chokepoint. Given a site's policy and the request context, decide whether to
/// serve. Called from `assets.rs` after the site is resolved and any token verified.
///
/// Two questions, in order:
///   1. *Authentication* — is a credential required here, and is one present? A
///      private site always requires one; a public site requires one only where a
///      matching route rule gates the path (see `route_gates`).
///   2. *Authorization* — for an authenticated caller, do their claims clear the
///      site's and route's allow-lists? Delegated to `authorize()`.
pub fn decide(policy: &SitePolicy, ctx: &RequestCtx) -> Decision {
    // Does this specific path force auth even on a public site? (routing restriction)
    let route = matching_route(policy, ctx.path);
    let needs_auth = policy.access == Access::Private || route_gates(route);

    match ctx.claims {
        // Unauthenticated. Fine for a fully-public path; a 401 otherwise.
        None if needs_auth => Decision::Unauthorized,
        None => Decision::Allow,
        // Authenticated: the credential is valid. Now the authorization question —
        // is THIS caller allowed on THIS site/path?
        Some(claims) => {
            if authorize(policy, route, claims) {
                Decision::Allow
            } else {
                Decision::Forbidden
            }
        }
    }
}

/// Find the most-specific `RouteRule` whose prefix matches `path`, if any.
fn matching_route<'a>(policy: &'a SitePolicy, path: &str) -> Option<&'a RouteRule> {
    policy
        .routes
        .iter()
        .filter(|r| path.starts_with(&r.prefix))
        .max_by_key(|r| r.prefix.len())
}

/// Does a matching route rule force authentication on its prefix? True when the rule
/// either explicitly sets `require_auth` OR declares any allow-list — because an
/// anonymous caller has no `aud`/`role` to satisfy a list, so listing one necessarily
/// implies "must be authenticated first". This keeps `decide()` from letting an
/// anonymous request slip past a role-restricted route just because `require_auth`
/// wasn't also set.
fn route_gates(route: Option<&RouteRule>) -> bool {
    route
        .map(|r| r.require_auth || !r.allow_audiences.is_empty() || !r.allow_roles.is_empty())
        .unwrap_or(false)
}

/// Decide whether an already-authenticated caller may access this site/path. Returns
/// `true` to allow. Encodes the access-control semantics chosen for this deployment:
///
///   • **Single coarse role.** Callers carry ONE `role` (derived from IdP groups in
///     `identity::role_for_groups`); site/route `allow_roles` are matched against it.
///
///   • **Empty allow-list = deny-all (fail closed).** A private site that names
///     neither an audience nor a role admits *nobody* — you must explicitly list who
///     may enter. This is why a bare `access = "private"` is safe by default.
///
///   • **AND across constrained dimensions.** Within `matches_lists`, an *empty* list
///     means "unconstrained on that dimension"; a *non-empty* list means the claim
///     must be a member. A caller must satisfy every dimension that IS constrained —
///     so `allow_roles = ["admin"]` with no audiences means "any admin", while adding
///     `allow_audiences = ["x"]` means "an admin whose token is also for audience x".
///
///   • **Routes narrow, never widen.** A matching `RouteRule`'s lists are an
///     *additional* gate layered on top of the site's; a caller must clear both. A
///     route can therefore only further restrict its prefix, never grant access the
///     site itself denies. A route with `require_auth` but no lists means simply "any
///     authenticated caller" for that prefix.
fn authorize(policy: &SitePolicy, route: Option<&RouteRule>, claims: &Claims) -> bool {
    // ── Site-level gate ────────────────────────────────────────────────────────
    // Only a PRIVATE site gates on identity site-wide. A public site is open to
    // everyone, and an authenticated visitor is still "everyone" — so we skip the
    // site gate entirely and rely on route rules for any locked-down prefixes.
    if policy.access == Access::Private {
        // Fail closed: a private site with no allow-lists at all admits no one.
        if policy.allow_audiences.is_empty() && policy.allow_roles.is_empty() {
            return false;
        }
        if !matches_lists(&policy.allow_audiences, &policy.allow_roles, claims) {
            return false;
        }
    }

    // ── Route-level gate ───────────────────────────────────────────────────────
    // A matching route rule with its own allow-lists narrows access to its prefix.
    // (A route with only `require_auth` and no lists imposes no extra allow-list
    // check here — authentication was already enforced by `decide`.)
    if let Some(route) = route
        && (!route.allow_audiences.is_empty() || !route.allow_roles.is_empty())
        && !matches_lists(&route.allow_audiences, &route.allow_roles, claims)
    {
        return false;
    }

    true
}

/// Does the caller satisfy an `(audiences, roles)` allow-list pair? Each dimension is
/// independent: an EMPTY list is "unconstrained on this dimension"; a NON-EMPTY list
/// requires the claim's value to be a member. The result is the AND of the two — the
/// caller must clear every dimension that is actually constrained.
///
/// Note: with BOTH lists empty this returns `true` (vacuously). Callers that must
/// fail-closed on "no lists at all" (a private site) check that condition first.
fn matches_lists(allow_audiences: &[String], allow_roles: &[String], claims: &Claims) -> bool {
    let aud_ok = allow_audiences.is_empty() || allow_audiences.contains(&claims.aud);
    let role_ok = allow_roles.is_empty() || allow_roles.contains(&claims.role);
    aud_ok && role_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A private site with no allow-lists — the simplest gated policy.
    fn private_site() -> SitePolicy {
        SitePolicy {
            access: Access::Private,
            ..Default::default()
        }
    }

    /// Verified claims with a given role + audience — the two values the allow-lists
    /// match on.
    fn claims_with(role: &str, aud: &str) -> Claims {
        Claims {
            sub: "u1".into(),
            iss: "test".into(),
            aud: aud.into(),
            iat: 0,
            exp: 0,
            role: role.into(),
            email: None,
            groups: vec![],
        }
    }

    /// A plain authenticated caller (role "user", the session audience).
    fn some_claims() -> Claims {
        claims_with("user", "cdn-session")
    }

    // ── The deterministic half of the truth table ──────────────────────────────
    // These branches turn ONLY on access-mode + presence of a credential, never on
    // authorize(), so they are permanent regardless of how Track B fills the stub.

    #[test]
    fn public_site_serves_anonymous() {
        let ctx = RequestCtx {
            path: "/",
            claims: None,
        };
        assert_eq!(decide(&SitePolicy::default(), &ctx), Decision::Allow);
    }

    #[test]
    fn private_site_challenges_anonymous() {
        let ctx = RequestCtx {
            path: "/",
            claims: None,
        };
        assert_eq!(decide(&private_site(), &ctx), Decision::Unauthorized);
    }

    #[test]
    fn route_require_auth_locks_a_path_on_a_public_site() {
        let policy = SitePolicy {
            access: Access::Public,
            routes: vec![RouteRule {
                prefix: "/internal".into(),
                require_auth: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        // The locked prefix challenges an anonymous caller…
        let locked = RequestCtx {
            path: "/internal/spec.html",
            claims: None,
        };
        assert_eq!(decide(&policy, &locked), Decision::Unauthorized);
        // …while the rest of the public site stays open.
        let open = RequestCtx {
            path: "/index.html",
            claims: None,
        };
        assert_eq!(decide(&policy, &open), Decision::Allow);
    }

    // ── matching_route: most-specific (longest) prefix wins ─────────────────────

    #[test]
    fn matching_route_prefers_longest_prefix() {
        let policy = SitePolicy {
            routes: vec![
                RouteRule {
                    prefix: "/a".into(),
                    ..Default::default()
                },
                RouteRule {
                    prefix: "/admin".into(),
                    require_auth: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        // `/admin/users` matches both "/a" and "/admin"; the longer one must win.
        let route = matching_route(&policy, "/admin/users").expect("a route matches");
        assert_eq!(route.prefix, "/admin");
        assert!(route.require_auth);
    }

    #[test]
    fn matching_route_none_when_no_prefix_matches() {
        let policy = SitePolicy {
            routes: vec![RouteRule {
                prefix: "/admin".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(matching_route(&policy, "/public").is_none());
    }

    // ── Authorization: the deny-all / single-role / narrowing semantics ─────────

    /// THE trap: `decide` runs `authorize` for every authenticated request, including
    /// on public sites. Being logged in must never lock a user OUT of public content.
    #[test]
    fn public_site_serves_authenticated_users_too() {
        let claims = some_claims();
        let ctx = RequestCtx {
            path: "/",
            claims: Some(&claims),
        };
        assert_eq!(decide(&SitePolicy::default(), &ctx), Decision::Allow);
    }

    /// Fail closed: a bare `access = "private"` (no allow-lists) admits nobody.
    #[test]
    fn empty_private_site_denies_every_authenticated_caller() {
        let claims = some_claims();
        let ctx = RequestCtx {
            path: "/",
            claims: Some(&claims),
        };
        assert_eq!(decide(&private_site(), &ctx), Decision::Forbidden);
    }

    #[test]
    fn private_site_admits_only_listed_roles() {
        let policy = SitePolicy {
            access: Access::Private,
            allow_roles: vec!["admin".into()],
            ..Default::default()
        };
        let admin = claims_with("admin", "cdn-session");
        let user = claims_with("user", "cdn-session");
        assert_eq!(
            decide(
                &policy,
                &RequestCtx {
                    path: "/",
                    claims: Some(&admin)
                }
            ),
            Decision::Allow
        );
        assert_eq!(
            decide(
                &policy,
                &RequestCtx {
                    path: "/",
                    claims: Some(&user)
                }
            ),
            Decision::Forbidden
        );
    }

    /// Two constrained dimensions AND together: the caller must clear BOTH.
    #[test]
    fn private_site_ands_role_and_audience() {
        let policy = SitePolicy {
            access: Access::Private,
            allow_roles: vec!["admin".into()],
            allow_audiences: vec!["gamedev-admin".into()],
            ..Default::default()
        };
        let good = claims_with("admin", "gamedev-admin");
        let wrong_aud = claims_with("admin", "some-other-app");
        assert_eq!(
            decide(
                &policy,
                &RequestCtx {
                    path: "/",
                    claims: Some(&good)
                }
            ),
            Decision::Allow
        );
        // Right role, wrong audience → the AND fails → Forbidden.
        assert_eq!(
            decide(
                &policy,
                &RequestCtx {
                    path: "/",
                    claims: Some(&wrong_aud)
                }
            ),
            Decision::Forbidden
        );
    }

    /// A public site with a role-locked prefix: anonymous is challenged, an authed
    /// non-matching caller is forbidden, and the right role is served — while the rest
    /// of the site stays fully public. (The `docs` + `/internal` example from the docs.)
    #[test]
    fn public_site_with_role_locked_route() {
        let policy = SitePolicy {
            access: Access::Public,
            routes: vec![RouteRule {
                prefix: "/internal".into(),
                require_auth: true,
                allow_roles: vec!["superadmin".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let path = "/internal/spec.html";
        // anonymous → 401
        assert_eq!(
            decide(&policy, &RequestCtx { path, claims: None }),
            Decision::Unauthorized
        );
        // authenticated but wrong role → 403
        let user = claims_with("user", "cdn-session");
        assert_eq!(
            decide(
                &policy,
                &RequestCtx {
                    path,
                    claims: Some(&user)
                }
            ),
            Decision::Forbidden
        );
        // right role → served
        let sa = claims_with("superadmin", "cdn-session");
        assert_eq!(
            decide(
                &policy,
                &RequestCtx {
                    path,
                    claims: Some(&sa)
                }
            ),
            Decision::Allow
        );
        // and the public part of the site is unaffected for the same "user".
        assert_eq!(
            decide(
                &policy,
                &RequestCtx {
                    path: "/index.html",
                    claims: Some(&user)
                }
            ),
            Decision::Allow
        );
    }

    /// A route that only sets `require_auth` (no lists) means "any authenticated
    /// caller" — it forces login but imposes no role/audience restriction.
    #[test]
    fn route_require_auth_only_admits_any_authenticated_caller() {
        let policy = SitePolicy {
            access: Access::Public,
            routes: vec![RouteRule {
                prefix: "/members".into(),
                require_auth: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let user = some_claims();
        assert_eq!(
            decide(
                &policy,
                &RequestCtx {
                    path: "/members/home",
                    claims: Some(&user)
                }
            ),
            Decision::Allow
        );
    }

    /// A route that declares `allow_roles` but leaves `require_auth = false` must STILL
    /// force auth — an anonymous caller can't satisfy a role list, so `route_gates`
    /// treats the list itself as implying authentication.
    #[test]
    fn route_with_roles_but_no_require_auth_still_challenges_anonymous() {
        let policy = SitePolicy {
            access: Access::Public,
            routes: vec![RouteRule {
                prefix: "/beta".into(),
                require_auth: false,
                allow_roles: vec!["beta".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            decide(
                &policy,
                &RequestCtx {
                    path: "/beta/x",
                    claims: None
                }
            ),
            Decision::Unauthorized
        );
    }
}
