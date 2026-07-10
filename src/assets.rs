//! Per-subdomain static site serving — with an access-control gate.
//!
//! One server, many client apps, selected by `Host`:
//!   `docs.example.com/...` → serve files from `<sites_dir>/docs/dist/`
//!
//! This is gdc's `assets.rs`, generalized. Every request runs through the policy
//! layer first (verify token if present → `policy::decide`); an allowed request is
//! then served from disk with a per-file `Cache-Control` (immutable for content-hashed
//! assets, `no-cache` for HTML). A miss 404s (optionally the site's `dist/404.html`)
//! unless the site opted into SPA fallback, in which case an extension-less client
//! route yields `index.html`. Registration order still matters — this installs a
//! `default_service` catch-all, so it mounts LAST.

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

/// Resolve site (Host) → enforce policy → serve file, SPA fallback, or 404.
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

    // ── Serve ──────────────────────────────────────────────────────────────────
    let dist = Path::new(&state.config.sites_dir).join(&site).join("dist");
    let raw = req.path().trim_start_matches('/');
    let req_path = if raw.is_empty() { "index.html" } else { raw };

    // 1. Serve the exact file if it exists, with a Cache-Control tuned to whether the
    //    filename is content-hashed (immutable) or mutable (HTML / other assets).
    if let Some(file) = safe_join(&dist, req_path)
        && file.is_file()
    {
        return serve_file(&req, &file, cache_control_for(req_path)).await;
    }

    // 2. No such file. On an SPA site an extension-LESS path is a client route → hand
    //    back index.html so the client router can take over. A path WITH an extension
    //    is a missing asset and must 404 (returning index.html there would answer a
    //    `.js`/`.css` URL with an HTML body and mask broken deploys). Non-SPA sites
    //    (the default) 404 every miss.
    if site_policy.spa && !has_extension(req_path) {
        let index = dist.join("index.html");
        if index.is_file() {
            return serve_file(&req, &index, "no-cache").await;
        }
    }

    // 3. A genuine 404 — the site's own dist/404.html if it ships one, else JSON.
    not_found_response(&req, &dist).await
}

/// Open `file` and attach `cache_control`. A plain 404 if the file vanished between
/// the `is_file` check and the open (a race or a broken symlink).
async fn serve_file(req: &HttpRequest, file: &Path, cache_control: &'static str) -> HttpResponse {
    use actix_web::http::header::{CACHE_CONTROL, HeaderValue};
    match NamedFile::open_async(file).await {
        Ok(named) => {
            // NamedFile already sets Content-Type + ETag + Last-Modified; we only add
            // the freshness policy on top.
            let mut resp = named.into_response(req);
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static(cache_control));
            resp
        }
        Err(_) => AppError::NotFound.error_response(),
    }
}

/// A real 404: prefer the site's own `dist/404.html` (served WITH a 404 status) so an
/// operator can ship a branded error page; otherwise the generic JSON 404.
async fn not_found_response(req: &HttpRequest, dist: &Path) -> HttpResponse {
    use actix_web::http::{
        StatusCode,
        header::{CACHE_CONTROL, HeaderValue},
    };
    let custom = dist.join("404.html");
    if custom.is_file()
        && let Ok(named) = NamedFile::open_async(&custom).await
    {
        let mut resp = named.into_response(req);
        *resp.status_mut() = StatusCode::NOT_FOUND;
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        return resp;
    }
    AppError::NotFound.error_response()
}

/// Does the final path segment carry a file extension? Extension-less paths are
/// treated as SPA client routes; paths with an extension are asset requests.
fn has_extension(req_path: &str) -> bool {
    Path::new(req_path).extension().is_some()
}

/// Cache-Control for a served path, keyed off its filename:
///   * HTML            → `no-cache` (always revalidate; the SPA shell must update)
///   * content-hashed  → immutable, 1 year (the URL changes when the bytes change)
///   * everything else → a modest 1-hour freshness window
fn cache_control_for(req_path: &str) -> &'static str {
    let name = req_path.rsplit('/').next().unwrap_or(req_path);
    if is_html(name) {
        "no-cache"
    } else if is_fingerprinted(name) {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=3600"
    }
}

fn is_html(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".html") || lower.ends_with(".htm")
}

/// Heuristic: does `name` carry a content hash (so its URL is stable per-content and
/// safe to cache forever)? We look for a hash-like token — ≥8 chars, lowercase hex,
/// with at least one digit — among the `.`/`-`/`_`-separated pieces of the stem.
///
/// Deliberately CONSERVATIVE: a false positive (caching a NON-hashed file as immutable
/// → it can't be updated for a year) is far worse than a false negative (a real hashed
/// file merely gets the 1-hour default), so we only claim "immutable" when confident.
fn is_fingerprinted(name: &str) -> bool {
    let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(name);
    stem.split(['.', '-', '_']).any(looks_like_content_hash)
}

fn looks_like_content_hash(token: &str) -> bool {
    token.len() >= 8
        && token
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        && token.chars().any(|c| c.is_ascii_digit())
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

    // ── Cache-Control heuristics ────────────────────────────────────────────────

    #[test]
    fn html_is_never_immutable() {
        assert_eq!(cache_control_for("index.html"), "no-cache");
        assert_eq!(cache_control_for("nested/page.HTM"), "no-cache");
    }

    #[test]
    fn content_hashed_assets_are_immutable() {
        // Vite/Webpack-style hashes: dot- or dash-separated hex tokens.
        assert_eq!(
            cache_control_for("assets/app.a1b2c3d4.js"),
            "public, max-age=31536000, immutable"
        );
        assert_eq!(
            cache_control_for("index-5f3a9c2e.css"),
            "public, max-age=31536000, immutable"
        );
        assert_eq!(
            cache_control_for("main.5f3a9c2e.chunk.js"),
            "public, max-age=31536000, immutable"
        );
    }

    #[test]
    fn non_hashed_assets_get_moderate_cache() {
        // A stable name must NOT be marked immutable (it has to stay updatable).
        assert_eq!(cache_control_for("logo.png"), "public, max-age=3600");
        assert_eq!(cache_control_for("styles.css"), "public, max-age=3600");
        // A hex-LOOKING word with no digit is treated as non-hashed (conservative).
        assert_eq!(cache_control_for("deadbeef.js"), "public, max-age=3600");
        // Too short to be a content hash.
        assert_eq!(cache_control_for("a1b2c3.js"), "public, max-age=3600");
    }

    // ── SPA route vs asset classification ───────────────────────────────────────

    #[test]
    fn has_extension_distinguishes_routes_from_assets() {
        assert!(!has_extension("dashboard")); // client route
        assert!(!has_extension("users/settings")); // nested client route
        assert!(has_extension("assets/app.js")); // asset
        assert!(has_extension("favicon.ico")); // asset
    }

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
