//! The verifying key.
//!
//! # Half a keypair, on purpose
//! gdc holds a full Ed25519 keypair and *signs* with the private half. The CDN sits
//! downstream: it only ever needs the **public** half to check signatures. That is
//! the entire point of choosing an asymmetric scheme — any number of services can
//! validate the auth server's tokens while the secret never leaves the issuer.
//!
//! So there's no key *generation* here (no `ed25519-dalek`, no `OsRng`): we load a
//! PEM public key from disk and wrap jsonwebtoken's `DecodingKey`.

use std::fs;

use jsonwebtoken::DecodingKey;

use crate::error::{AppError, AppResult};

/// The single key used to verify every JWT. Cheap to hold for the whole process.
#[derive(Clone)]
pub struct VerifyKey {
    pub decoding: DecodingKey,
}

impl VerifyKey {
    /// Load an Ed25519 **public** key in PEM (SPKI) form — what
    /// `openssl pkey -in priv.pem -pubout` produces, and what the auth server can
    /// publish safely. Fails loudly on boot if the file is missing or malformed:
    /// a CDN configured for private sites but unable to verify tokens must not
    /// silently start (it would fail *every* private request as 401 with no clue why).
    pub fn load_pem(path: &str) -> AppResult<Self> {
        let pem = fs::read(path).map_err(AppError::internal)?;
        let decoding = DecodingKey::from_ed_pem(&pem).map_err(|e| {
            AppError::Internal(format!("invalid Ed25519 public key at {path}: {e}").into())
        })?;
        tracing::info!(path, "loaded JWT verifying (public) key");
        Ok(Self { decoding })
    }
}
