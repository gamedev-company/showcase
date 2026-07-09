//! The `/saml/*` endpoints — the SP-initiated SSO flow.
//!
//!   GET  /saml/metadata  → our SP metadata XML (register this URL in Okta)
//!   GET  /saml/login      → 302 to Okta with an AuthnRequest (RelayState = target)
//!   POST /saml/acs        → consume Okta's assertion, mint a session, 302 to target
//!   GET  /saml/logout     → clear the session cookie
//!
//! These are registered under a `/saml` scope in `main`, BEFORE the static catch-all,
//! so they aren't shadowed by it. Only compiled with `--features saml`.

use actix_web::{HttpResponse, Responder, web};
use serde::Deserialize;

use crate::{
    saml::{SamlSp, claims},
    session,
    state::AppState,
};

/// Mount the SAML endpoints. Called from `main` inside a `web::scope("/saml")`.
pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.route("/metadata", web::get().to(metadata))
        .route("/login", web::get().to(login))
        .route("/acs", web::post().to(acs))
        .route("/logout", web::get().to(logout));
}

/// SP metadata for Okta's auto-config.
async fn metadata(sp: web::Data<SamlSp>) -> impl Responder {
    match sp.metadata_xml() {
        Ok(xml) => HttpResponse::Ok()
            .content_type("application/samlmetadata+xml")
            .body(xml),
        Err(_) => HttpResponse::InternalServerError().finish(),
    }
}

#[derive(Deserialize)]
struct LoginQuery {
    /// Where to send the user after login. Defaults to "/".
    #[serde(rename = "RelayState", default)]
    relay_state: Option<String>,
}

/// Begin SP-initiated SSO: redirect the browser to Okta.
async fn login(sp: web::Data<SamlSp>, q: web::Query<LoginQuery>) -> impl Responder {
    let relay = q.relay_state.clone().unwrap_or_else(|| "/".to_string());
    match sp.login_url(&relay) {
        Ok(url) => HttpResponse::Found()
            .insert_header(("Location", url))
            .finish(),
        Err(_) => HttpResponse::InternalServerError().body("failed to start SSO"),
    }
}

#[derive(Deserialize)]
struct AcsForm {
    #[serde(rename = "SAMLResponse")]
    saml_response: String,
    #[serde(rename = "RelayState", default)]
    relay_state: Option<String>,
}

/// Assertion Consumer Service: Okta POSTs the signed response here. We validate it,
/// map the assertion to claims, mint a session cookie, and bounce to RelayState.
async fn acs(
    sp: web::Data<SamlSp>,
    state: web::Data<AppState>,
    form: web::Form<AcsForm>,
) -> impl Responder {
    // 1. Verify signature + parse (samael does the XML-DSig check).
    let assertion = match sp.validate(&form.saml_response) {
        Ok(a) => a,
        Err(_) => return HttpResponse::Unauthorized().body("invalid SAML assertion"),
    };

    // 2. Map the authenticated identity onto our Claims. The group→role policy lives
    //    in `identity.rs`; `admin_groups` (SAML_ADMIN_GROUPS) drives who becomes admin.
    let extracted = claims::extract(&assertion);
    let user_claims = claims::map_to_claims(
        &extracted,
        &state.config.jwt_issuer,
        &state.config.saml.admin_groups,
    );

    // 3. Mint a session cookie. Requires SESSION_SECRET — without it we can't issue
    //    a session, so SSO can't complete.
    let Some(secret) = state.config.session_secret.as_deref() else {
        return HttpResponse::InternalServerError().body("SESSION_SECRET not configured");
    };
    let Some(token) = session::mint(secret, user_claims, state.config.session_ttl_secs) else {
        return HttpResponse::InternalServerError().body("failed to mint session");
    };

    // Secure flag: explicit SESSION_COOKIE_SECURE override, else inferred from the
    // issuer scheme (see Config::cookie_secure — the override is what a TLS-terminating
    // proxy needs, since the app itself only sees plain HTTP behind it).
    let secure = state.config.cookie_secure();
    let cookie = session::build_cookie(
        &state.config.session_cookie_name,
        token,
        state.config.session_ttl_secs,
        secure,
    );

    let target = form.relay_state.clone().unwrap_or_else(|| "/".to_string());
    HttpResponse::Found()
        .cookie(cookie)
        .insert_header(("Location", target))
        .finish()
}

/// Clear the session cookie. (IdP-side single logout is a future extension.)
async fn logout(state: web::Data<AppState>) -> impl Responder {
    HttpResponse::Found()
        .cookie(session::clear_cookie(&state.config.session_cookie_name))
        .insert_header(("Location", "/"))
        .finish()
}
