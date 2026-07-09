//! Token verification (verify-only).
//!
//! Unlike gdc's `auth` (which also mints tokens, hashes passwords, and owns a user
//! table), the CDN's auth surface is a single question: *"is this Bearer token one
//! the upstream auth server really signed, and is it still valid?"* Everything past
//! that — *who may see this particular site* — is the policy layer's job.

pub mod jwt;
pub mod keys;
