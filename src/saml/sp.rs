//! The `samael` adapter — all direct SAML-library contact is isolated here.
//!
//! Keeping every `samael` call behind this thin surface means: (1) the routes layer
//! stays library-agnostic, and (2) if a `samael` method name shifts between versions
//! there is exactly one file to touch. The three operations the SP needs:
//!   * build     — assemble the SP from Okta metadata + our SP keypair (startup).
//!   * login_url — turn a RelayState into a redirect URL to Okta (SP-initiated).
//!   * validate  — verify + parse Okta's assertion into a `samael::schema::Assertion`.

use std::fs;

use samael::metadata::EntityDescriptor;
use samael::schema::Assertion;
use samael::service_provider::{ServiceProvider, ServiceProviderBuilder};

use crate::{config::SamlConfig, error::AppError};

/// Long-lived SP handle shared across workers via `web::Data`. Holds the parsed
/// `samael` ServiceProvider plus the IdP SSO URL we redirect to and the few values
/// we serialize into our own SP metadata.
pub struct SamlSp {
    sp: ServiceProvider,
    idp_sso_url: String,
    entity_id: String,
    acs_url: String,
    /// Base64 (DER) of the SP signing certificate, for the `<X509Certificate>` in our
    /// metadata. Taken straight from the PEM body so no base64 encoder is needed.
    cert_b64: String,
}

impl SamlSp {
    /// Assemble the ServiceProvider from configuration. Fatal on boot if the IdP
    /// metadata or SP keypair can't be loaded — an SP that can't validate assertions
    /// must not start (it would silently fail every login).
    pub fn build(cfg: &SamlConfig) -> Result<Self, AppError> {
        let meta_path = cfg.idp_metadata_path.as_deref().ok_or_else(|| {
            bad("SAML_IDP_METADATA_PATH is required when the `saml` feature is on")
        })?;
        let idp_sso_url = cfg
            .idp_sso_url
            .clone()
            .ok_or_else(|| bad("SAML_IDP_SSO_URL is required when the `saml` feature is on"))?;

        // Okta's metadata XML carries its signing certificate — the trust anchor
        // that validates every assertion.
        let idp_xml = fs::read_to_string(meta_path).map_err(AppError::internal)?;
        let idp_metadata: EntityDescriptor = samael::metadata::de::from_str(&idp_xml)
            .map_err(|e| internal(format!("parse idp metadata: {e}")))?;

        // The SP's own RSA keypair (signs AuthnRequests / decrypts assertions).
        let key_path = cfg.sp_private_key_path.as_deref().ok_or_else(|| {
            bad("SAML_SP_PRIVATE_KEY_PATH is required (samael needs an SP keypair)")
        })?;
        let cert_path = cfg
            .sp_cert_path
            .as_deref()
            .ok_or_else(|| bad("SAML_SP_CERT_PATH is required (samael needs an SP keypair)"))?;

        // samael's `key` slot is an openssl `PKey<Private>` — load it directly (this
        // also transparently handles PKCS#1 and PKCS#8 RSA PEMs).
        let key = openssl::pkey::PKey::private_key_from_pem(
            &fs::read(key_path).map_err(AppError::internal)?,
        )
        .map_err(|e| internal(format!("sp private key: {e}")))?;

        // samael's `certificate` slot is a `CertificateDer`, not an openssl `X509` —
        // parse the PEM, hand the builder the DER bytes, and stash the base64 body for
        // our own metadata endpoint.
        let cert_pem = fs::read_to_string(cert_path).map_err(AppError::internal)?;
        let cert = openssl::x509::X509::from_pem(cert_pem.as_bytes())
            .map_err(|e| internal(format!("sp certificate: {e}")))?;
        let cert_der = cert
            .to_der()
            .map_err(|e| internal(format!("sp certificate to der: {e}")))?;
        let cert_b64 = pem_body(&cert_pem);

        let sp = ServiceProviderBuilder::default()
            .entity_id(cfg.sp_entity_id.clone())
            .key(key)
            .certificate(samael::crypto::CertificateDer::from(cert_der))
            .idp_metadata(idp_metadata)
            .acs_url(cfg.acs_url.clone())
            .slo_url(cfg.slo_url.clone().unwrap_or_default())
            .allow_idp_initiated(false) // SP-initiated only: we always start the flow
            .build()
            .map_err(|e| internal(format!("build service provider: {e}")))?;

        Ok(Self {
            sp,
            idp_sso_url,
            entity_id: cfg.sp_entity_id.clone(),
            acs_url: cfg.acs_url.clone(),
            cert_b64,
        })
    }

    /// Build the redirect URL that sends the browser to Okta to authenticate,
    /// carrying `relay_state` (the original URL the user was trying to reach) so we
    /// can bounce them back after login.
    pub fn login_url(&self, relay_state: &str) -> Result<String, AppError> {
        let authn = self
            .sp
            .make_authentication_request(&self.idp_sso_url)
            .map_err(|e| internal(format!("make authn request: {e}")))?;
        let url = authn
            .redirect(relay_state)
            .map_err(|e| internal(format!("authn redirect: {e}")))?
            .ok_or_else(|| internal("authn redirect produced no URL".into()))?;
        Ok(url.to_string())
    }

    /// Verify the SIGNATURE and parse the base64 SAML response Okta POSTed. This is
    /// the security-critical step — samael performs the XML-DSig validation against
    /// the IdP cert. Returns the parsed assertion on success.
    pub fn validate(&self, base64_response: &str) -> Result<Assertion, AppError> {
        self.sp
            .parse_base64_response(base64_response, None)
            // Any validation failure is an auth failure from the client's view.
            .map_err(|e| {
                tracing::warn!(error = %e, "SAML assertion validation failed");
                AppError::Unauthorized
            })
    }

    /// SP metadata XML for the `/saml/metadata` endpoint (hand this URL to Okta so it
    /// can auto-configure the SP side).
    ///
    /// We build this ourselves rather than via samael's serializer: SP metadata is
    /// small and fixed-shape (entityID + a signing cert + the POST ACS endpoint), and
    /// hand-building it avoids coupling to samael's internal quick-xml `Event` types.
    pub fn metadata_xml(&self) -> Result<String, AppError> {
        Ok(format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="{entity_id}">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo>
        <ds:X509Data>
          <ds:X509Certificate>{cert}</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{acs}" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
"#,
            entity_id = xml_escape(&self.entity_id),
            cert = self.cert_b64,
            acs = xml_escape(&self.acs_url),
        ))
    }
}

/// Concatenate the base64 body of a PEM document (drop the `-----BEGIN/END-----`
/// armor and all newlines) — the exact bytes an XML `<X509Certificate>` wants.
fn pem_body(pem: &str) -> String {
    pem.lines()
        .filter(|line| !line.starts_with("-----"))
        .collect()
}

/// Minimal XML attribute/text escaping for the handful of config-supplied values we
/// interpolate into the metadata document.
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn bad(msg: &str) -> AppError {
    AppError::Internal(msg.to_string().into())
}
fn internal(msg: String) -> AppError {
    AppError::Internal(msg.into())
}
