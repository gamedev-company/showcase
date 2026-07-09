//! Shared application state.
//!
//! Same actix pattern as gdc: build the long-lived resources once, wrap in
//! `web::Data<T>` (an `Arc`), and every worker thread + handler shares one copy.
//! Where gdc's `AppState` carried a DB pool, signing keys, and a game hub, the
//! CDN's carries only what host-routed serving with access control needs.

use crate::{auth::keys::VerifyKey, config::Config, policy::SitePolicies};

pub struct AppState {
    /// Parsed, validated configuration.
    pub config: Config,

    /// The verifying (public) key, if auth is configured. `None` ⇒ auth disabled:
    /// tokens are never checked and every `access = "private"` site fails closed.
    pub verify_key: Option<VerifyKey>,

    /// The per-site access-control manifest, loaded once at startup.
    pub policies: SitePolicies,
}

impl AppState {
    pub fn new(config: Config, verify_key: Option<VerifyKey>, policies: SitePolicies) -> Self {
        Self {
            config,
            verify_key,
            policies,
        }
    }
}
