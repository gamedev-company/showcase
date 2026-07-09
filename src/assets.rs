//! Per-subdomain static site serving — with an access-control gate.
//!
//! One server, many client apps, selected by `Host`:
//!   `docs.example.com/...` → serve files from `<sites_dir>/docs/dist/`
//!
//! This is gdc's `assets.rs`, generalized: the site-resolution + path-traversal-safe
//! file serving is unchanged, but before serving we run the request through the
//! policy layer (verify token if present → `policy::decide`). Registration order
//! still matters — this installs a `default_service` catch-all, so it mounts LAST.

use std::path::{Component, Path, PathBuf};

use actix_files::NamedFile;
use actix_web::{HttpRequest, HttpResponse, ResponseError, web};

use crate::{
    auth::jwt::{self, Claims},
    config::Config,
    error::AppError,
    policy::{self, Decision, RequestCtx},
    session,
    state::AppState,
};

/// Register the host-routed handler as the App's catch-all. Mounted LAST in `main`
/// so `/health` matches first; everything else lands here.
pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.default_service(web::route().to(serve_site));
}

/// Resolve site (Host) → enforce policy → serve file or SPA fallback.
async fn serve_site(req: HttpRequest, state: web::Data<AppState>) -> HttpResponse {
    let site = resolve_site(&req, &state.config);

    // Normalized path with a guaranteed leading '/', for policy matching.
    let path = req.path();
    let norm_path = if path.is_empty() { "/" } else { path };

    // ── Access-control gate ────────────────────────────────────────────────────
    // Establish identity from EITHER a session cookie (browser, post-SSO) OR an
    // upstream Bearer token (API/machine client). Either yields `Claims`; neither
    // yields `None` — `decide` then treats that per the site's policy.
    let claims = authenticate(&req, &state);

    let site_policy = state.policies.for_site(&site);
    let ctx = RequestCtx {
        path: norm_path,
        claims: claims.as_ref(),
    };

    match policy::decide(&site_policy, &ctx) {
        Decision::Allow => {}
        // A browser with no session is sent to SSO; an API client gets a plain 401.
        Decision::Unauthorized => return unauthorized_response(&req, norm_path),
        Decision::Forbidden => return AppError::Forbidden.error_response(),
    }

    // ── Serve (unchanged from gdc) ─────────────────────────────────────────────
    let dist = Path::new(&state.config.sites_dir).join(&site).join("dist");
    let raw = req.path().trim_start_matches('/');
    let req_path = if raw.is_empty() { "index.html" } else { raw };

    if let Some(file) = safe_join(&dist, req_path)
        && file.is_file()
        && let Ok(named) = NamedFile::open_async(&file).await
    {
        return named.into_response(&req);
    }

    // SPA fallback: hand back the site's index.html for client-routed paths.
    match NamedFile::open_async(dist.join("index.html")).await {
        Ok(named) => named.into_response(&req),
        Err(_) => HttpResponse::NotFound().body(format!(
            "site '{site}' is not built (no {}/index.html)",
            dist.display()
        )),
    }
}

/// Resolve the caller's identity, trying both credential shapes:
///   1. the HS256 **session cookie** minted after SSO (the browser path), then
///   2. an upstream EdDSA **Bearer token** (the API/machine path).
///
/// Returns the first that verifies, or `None` (unauthenticated).
fn authenticate(req: &HttpRequest, state: &AppState) -> Option<Claims> {
    if let Some(secret) = state.config.session_secret.as_deref()
        && let Some(cookie) = req.cookie(&state.config.session_cookie_name)
        && let Some(claims) = session::verify(secret, cookie.value())
    {
        return Some(claims);
    }
    if let Some(key) = state.verify_key.as_ref()
        && let Some(token) = jwt::bearer_token(req)
        && let Ok(claims) = jwt::verify(key, &token, &state.config.jwt_issuer)
    {
        return Some(claims);
    }
    None
}

/// Render a policy `Unauthorized` outcome. A browser (`Accept: text/html`) with SSO
/// compiled in is redirected into the SAML login flow, carrying the URL it wanted as
/// RelayState so it lands back there after authenticating. Everything else — API
/// clients, or builds without the `saml` feature — gets a plain 401.
#[cfg_attr(not(feature = "saml"), allow(unused_variables))]
fn unauthorized_response(req: &HttpRequest, target: &str) -> HttpResponse {
    #[cfg(feature = "saml")]
    {
        let wants_html = req
            .headers()
            .get(actix_web::http::header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .map(|a| a.contains("text/html"))
            .unwrap_or(false);
        if wants_html {
            let location = format!("/saml/login?RelayState={}", percent_encode(target));
            return HttpResponse::Found()
                .insert_header(("Location", location))
                .finish();
        }
    }
    AppError::Unauthorized.error_response()
}

/// Minimal RFC-3986 percent-encoding for the RelayState query value (avoids pulling
/// a url/encoding crate into the base build). Unreserved chars pass through; all
/// else becomes `%XX`.
#[cfg(feature = "saml")]
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Determine which site a request is for from its `Host`.
fn resolve_site(req: &HttpRequest, config: &Config) -> String {
    let host = {
        let info = req.connection_info();
        info.host().split(':').next().unwrap_or("").to_string()
    };
    match subdomain_label(&host, &config.base_domain) {
        Some(label) if is_valid_label(&label) => label,
        _ => config.default_site.clone(),
    }
}

/// Extract the subdomain label from a host. `None` for the apex or bare `localhost`.
fn subdomain_label(host: &str, base_domain: &str) -> Option<String> {
    if host == base_domain || host == "localhost" || host.is_empty() {
        return None;
    }
    for suffix in [format!(".{base_domain}"), ".localhost".to_string()] {
        if let Some(prefix) = host.strip_suffix(&suffix) {
            return Some(prefix.to_string());
        }
    }
    host.split_once('.').map(|(first, _)| first.to_string())
}

/// A valid site/subdomain label — also the path-traversal guard: no `.`, `/`, `..`,
/// so it can never escape `sites_dir`.
fn is_valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Join a request path onto `base`, allowing ONLY normal components. Any `..`,
/// absolute root, or Windows prefix returns `None` — no reading outside the dist.
fn safe_join(base: &Path, req_path: &str) -> Option<PathBuf> {
    let mut out = base.to_path_buf();
    for component in Path::new(req_path).components() {
        match component {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(out)
}

/// Scan `sites_dir` for valid site directories (called at startup for logging).
pub fn discover_sites(sites_dir: &str) -> Vec<String> {
    let mut sites = Vec::new();
    let Ok(entries) = std::fs::read_dir(sites_dir) else {
        return sites;
    };
    for entry in entries.flatten() {
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
            && let Some(name) = entry.file_name().to_str()
            && is_valid_label(name)
        {
            sites.push(name.to_string());
        }
    }
    sites.sort();
    sites
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── safe_join: THE path-traversal guard ────────────────────────────────────
    // Everything this function lets through is a path we will open and stream to a
    // client. A single escape here is a file-disclosure vulnerability, so these
    // tests enumerate the escape vectors explicitly rather than trusting the impl.

    #[test]
    fn safe_join_allows_normal_and_nested_paths() {
        let base = Path::new("/sites/docs/dist");
        assert_eq!(
            safe_join(base, "index.html"),
            Some(PathBuf::from("/sites/docs/dist/index.html"))
        );
        assert_eq!(
            safe_join(base, "assets/app.js"),
            Some(PathBuf::from("/sites/docs/dist/assets/app.js"))
        );
    }

    #[test]
    fn safe_join_rejects_parent_traversal() {
        let base = Path::new("/sites/docs/dist");
        // The canonical attack: climb out of the dist and read arbitrary files.
        assert_eq!(safe_join(base, "../../../etc/passwd"), None);
        // A `..` buried mid-path must be rejected too, not just a leading one.
        assert_eq!(safe_join(base, "assets/../../secret"), None);
    }

    #[test]
    fn safe_join_rejects_absolute_root() {
        let base = Path::new("/sites/docs/dist");
        // An absolute request path would otherwise reset the join to `/etc/passwd`.
        assert_eq!(safe_join(base, "/etc/passwd"), None);
    }

    #[test]
    fn safe_join_ignores_curdir_but_keeps_the_rest() {
        let base = Path::new("/sites/docs/dist");
        assert_eq!(
            safe_join(base, "./assets/./app.js"),
            Some(PathBuf::from("/sites/docs/dist/assets/app.js"))
        );
    }

    // ── is_valid_label: DNS label + the second half of the traversal guard ──────

    #[test]
    fn is_valid_label_accepts_dns_labels() {
        assert!(is_valid_label("www"));
        assert!(is_valid_label("my-app"));
        assert!(is_valid_label("app123"));
        assert!(is_valid_label(&"a".repeat(63))); // max length
    }

    #[test]
    fn is_valid_label_rejects_traversal_and_bad_chars() {
        assert!(!is_valid_label("")); // empty
        assert!(!is_valid_label(&"a".repeat(64))); // over 63
        assert!(!is_valid_label("..")); // traversal
        assert!(!is_valid_label("a.b")); // dot ⇒ could escape into another path segment
        assert!(!is_valid_label("a/b")); // slash ⇒ separator
        assert!(!is_valid_label("App")); // uppercase (labels are lowercase)
        assert!(!is_valid_label("under_score")); // underscore not a DNS label char
    }

    // ── subdomain_label: Host → site name ──────────────────────────────────────

    #[test]
    fn subdomain_label_extracts_from_base_domain_and_localhost() {
        assert_eq!(
            subdomain_label("docs.example.com", "example.com"),
            Some("docs".to_string())
        );
        // `.localhost` is always accepted for dev regardless of base_domain.
        assert_eq!(
            subdomain_label("docs.localhost", "example.com"),
            Some("docs".to_string())
        );
    }

    #[test]
    fn subdomain_label_returns_none_for_apex_and_bare_localhost() {
        // Apex and bare localhost have no subdomain → caller falls back to DEFAULT_SITE.
        assert_eq!(subdomain_label("example.com", "example.com"), None);
        assert_eq!(subdomain_label("localhost", "example.com"), None);
        assert_eq!(subdomain_label("", "example.com"), None);
    }

    #[test]
    fn subdomain_label_takes_first_label_of_unknown_host() {
        // A host that isn't under base_domain still yields its first label (which
        // is_valid_label then vets before it's used as a directory name).
        assert_eq!(
            subdomain_label("docs.other.net", "example.com"),
            Some("docs".to_string())
        );
    }
}
