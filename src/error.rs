//! Centralised error handling.
//!
//! A handler (or the serve path) returns `Result<_, AppError>`; because `AppError`
//! implements actix-web's [`ResponseError`], `?`-bubbled errors become correct HTTP
//! responses (status + JSON body). Ported from gdc almost verbatim — this layer was
//! never app-specific, which is exactly why it generalizes cleanly.

use actix_web::{HttpResponse, http::StatusCode};
use serde::Serialize;

/// Every fallible operation in this crate ultimately produces one of these.
///
/// The `Internal` variant deliberately does not leak its inner message to the
/// client (it could expose paths/secrets); it logs server-side and returns 500.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// The resolved site (or file) does not exist → 404.
    // TODO(Track C): constructed once real-404 vs SPA-fallback handling lands.
    #[allow(dead_code)]
    #[error("not found")]
    NotFound,

    /// The client sent something invalid → 400. Carries a client-safe message.
    #[allow(dead_code)]
    #[error("{0}")]
    BadRequest(String),

    /// No / invalid credentials → 401. A private site with a missing or unverifiable
    /// token lands here.
    #[error("authentication required")]
    Unauthorized,

    /// Authenticated, but not allowed to see this site/path → 403. This is the
    /// outcome the policy layer returns when a valid token fails an allow-list.
    #[error("you do not have permission to access this resource")]
    Forbidden,

    /// Anything unexpected → 500. The boxed source is logged, never returned.
    #[error("internal server error")]
    Internal(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl AppError {
    /// `AppError::internal(e)` instead of the noisy `Box::new` dance.
    #[allow(dead_code)]
    pub fn internal<E>(err: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        AppError::Internal(Box::new(err))
    }
}

/// The JSON shape every error response takes: `{ "error": "message" }`.
#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
}

impl actix_web::ResponseError for AppError {
    fn status_code(&self) -> StatusCode {
        match self {
            AppError::NotFound => StatusCode::NOT_FOUND,
            AppError::BadRequest(_) => StatusCode::BAD_REQUEST,
            AppError::Unauthorized => StatusCode::UNAUTHORIZED,
            AppError::Forbidden => StatusCode::FORBIDDEN,
            AppError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn error_response(&self) -> HttpResponse {
        if let AppError::Internal(source) = self {
            tracing::error!(error = %source, "internal server error");
        }
        HttpResponse::build(self.status_code()).json(ErrorBody {
            error: &self.to_string(),
        })
    }
}

/// Crate-wide alias so signatures read `AppResult<T>`.
#[allow(dead_code)]
pub type AppResult<T, E = AppError> = std::result::Result<T, E>;
