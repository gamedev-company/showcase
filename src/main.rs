//! `cdn` — a generalized, host-routed static site server with per-site access control.
//!
//! Distilled from gdc's serving spine: the composition-root shape, the Host-header
//! site routing, the typed-config-from-env discipline, and the error→HTTP layer —
//! minus the database, token minting, game hub, and admin surface. What it ADDS is
//! a data-driven access-control layer (`policy.rs` + `sites.toml`) so a site can be
//! public or gated behind a verified JWT without a recompile.

mod assets;
mod auth;
mod config;
mod error;
mod identity;
mod policy;
#[cfg(feature = "saml")]
mod saml;
mod session;
mod state;

use std::io;

use actix_web::{
    App, HttpResponse, HttpServer, Responder, get,
    middleware::{Compress, DefaultHeaders},
    web,
};
use tracing_actix_web::TracingLogger;
use tracing_subscriber::{EnvFilter, fmt};

use crate::{auth::keys::VerifyKey, config::Config, policy::SitePolicies, state::AppState};

/// Liveness/readiness probe.
#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({ "status": "ok" }))
}

/// Always-on security headers. `nosniff` stops MIME-sniffing; `SAMEORIGIN` blocks
/// cross-origin framing (clickjacking) while letting a site frame itself; the referrer
/// policy trims the `Referer` leaked cross-origin. HSTS is added only when enabled —
/// it's a browser-side commitment to HTTPS (see `Config::security_hsts`).
fn security_headers(hsts: bool) -> DefaultHeaders {
    use actix_web::http::header;
    let headers = DefaultHeaders::new()
        .add((header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .add((header::X_FRAME_OPTIONS, "SAMEORIGIN"))
        .add((header::REFERRER_POLICY, "strict-origin-when-cross-origin"));
    if hsts {
        headers.add((
            header::STRICT_TRANSPORT_SECURITY,
            "max-age=31536000; includeSubDomains",
        ))
    } else {
        headers
    }
}

#[actix_web::main]
async fn main() -> io::Result<()> {
    dotenvy::dotenv().ok();

    fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    // 1. Parse configuration once. No required vars for a purely-public CDN.
    let config = Config::from_env();

    // 2. Load the verifying (public) key IF configured. Absent ⇒ auth disabled.
    //    A parse failure is fatal: a CDN told to verify but unable to must not boot.
    let verify_key = match config.jwt_public_key_path.as_deref() {
        Some(path) => Some(VerifyKey::load_pem(path).map_err(io::Error::other)?),
        None => {
            tracing::warn!(
                "JWT_PUBLIC_KEY_PATH not set — auth disabled. Any site marked \
                 access = \"private\" will fail closed (403/401)."
            );
            None
        }
    };

    // 3. Load the per-site access-control manifest. Absent ⇒ every site public.
    let policies = SitePolicies::load(config.policy_path.as_deref()).map_err(io::Error::other)?;

    let discovered = assets::discover_sites(&config.sites_dir);
    tracing::info!(
        bind_addr = %config.bind_addr,
        base_domain = %config.base_domain,
        sites_dir = %config.sites_dir,
        default_site = %config.default_site,
        auth = verify_key.is_some(),
        gated_sites = ?policies.sites.keys().collect::<Vec<_>>(),
        discovered = ?discovered,
        "starting cdn"
    );

    // Build the SAML Service Provider up front (fatal if misconfigured) so every
    // worker shares one. Only when the `saml` feature is compiled in.
    #[cfg(feature = "saml")]
    let saml_sp = web::Data::new(saml::SamlSp::build(&config.saml).map_err(io::Error::other)?);

    let bind_addr = config.bind_addr.clone();
    let shutdown_timeout = config.shutdown_timeout_secs;
    let hsts = config.security_hsts;
    let app_state = web::Data::new(AppState::new(config, verify_key, policies));

    let server = HttpServer::new(move || {
        let app = App::new()
            .app_data(app_state.clone())
            .wrap(TracingLogger::default())
            // Negotiated response compression (gzip/brotli/zstd via Accept-Encoding).
            .wrap(Compress::default())
            // Uniform security headers on every response.
            .wrap(security_headers(hsts))
            .service(health);

        // SSO endpoints, registered BEFORE the catch-all so it can't shadow them.
        #[cfg(feature = "saml")]
        let app = app
            .app_data(saml_sp.clone())
            .service(web::scope("/saml").configure(saml::routes::configure));

        // Catch-all static serving LAST — it installs a default_service, so it must
        // be registered after every real route or it would shadow them.
        app.configure(assets::configure)
    })
    .bind(&bind_addr)?
    // actix installs SIGINT/SIGTERM handlers; on either it stops accepting and lets
    // in-flight requests finish for up to this window before forcing workers down.
    .shutdown_timeout(shutdown_timeout)
    .run();

    // `run()` resolves once the graceful shutdown completes (or the server errors).
    let outcome = server.await;
    tracing::info!("cdn stopped");
    outcome
}
