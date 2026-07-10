# cdn

A generalized, host-routed static site server with per-site access control.

It's the **serving spine of [gdc](../gamedevcompany)**, lifted out and made
reusable: one binary serves many static sites, each selected by the request's
`Host` header, each optionally gated behind a verified JWT. No database, no token
minting, no application code — you point it at a folder of built `dist/`s and
describe who-can-see-what in a TOML manifest.

## How a request flows

```
Host: docs.example.com  /internal/spec.html
        │
        ▼
  resolve_site()  ──►  "docs"           (subdomain of BASE_DOMAIN)
        │
        ▼
  verify Bearer token (if present & JWT_PUBLIC_KEY_PATH set)  ──►  Option<Claims>
        │
        ▼
  policy::decide(site_policy, ctx)  ──►  Allow | Unauthorized(401) | Forbidden(403)
        │  (Allow)
        ▼
  serve  sites/docs/dist/internal/spec.html   (SPA-fallback to index.html)
```

The site directory layout it expects:

```
sites/
  www/dist/index.html
  docs/dist/index.html
  admin/dist/index.html
```

## Quick start

```sh
cp .env.example .env          # optional — defaults run a public CDN
mkdir -p sites/www/dist && echo '<h1>hello</h1>' > sites/www/dist/index.html
make run
curl -H 'Host: www.localhost' http://127.0.0.1:8080/
```

## Access control

Gating lives entirely in `sites.toml` (copy from `sites.toml.example`, point
`POLICY_PATH` at it). A site not listed there is public. Identity reaches the policy
layer two ways — a **session cookie** (browser, minted after SSO) or an upstream
**Bearer JWT** (API clients, verified against `JWT_PUBLIC_KEY_PATH`; `cdn` never
holds a private verify key). Either yields the same `Claims` that `policy::decide()`
evaluates.

## SAML / Okta SSO (optional feature)

Browsers authenticate the **initial session** via Okta over SAML. The CDN is the
SAML **Service Provider**: an unauthenticated browser hitting a private site is
redirected to Okta, and Okta's signed assertion is consumed at `/saml/acs`, which
mints the session cookie above.

```
browser → private site (no cookie) → 302 /saml/login → Okta
Okta → POST assertion → /saml/acs → validate (XML-DSig) → Set-Cookie → 302 back
browser → private site (cookie) → verify → Claims → policy → serve
```

This is behind the **`saml` Cargo feature** so the base CDN stays pure-Rust. Enabling
it pulls in `samael`, which binds native libraries — install them first:

```sh
# macOS
brew install pkg-config libxml2 xmlsec1 openssl
# then
cargo build --features saml
```

Configure the IdP/SP via the `SAML_*` and `SESSION_*` vars in `.env.example`. The
one piece of policy you must write is the **attribute→Claims mapping** —
`map_to_claims()` in `src/saml/claims.rs` — which decides how Okta groups become a
`role`. It ships as a stub.

> Status: the `saml` module now **compiles and runs** — verified by building the
> Docker image (`--features saml`) and booting it: `/saml/metadata`, `/saml/login`
> (302 to the IdP with a real `SAMLRequest`), and the browser SSO redirect on a private
> site all work against a self-signed SP keypair + a stub IdP metadata. The `samael`
> 0.0.22 API differed from the docs in three places (`ServiceProviderBuilder::key`
> takes an openssl `PKey`, `certificate` takes a `CertificateDer`, and there is no
> `EntityDescriptor::to_xml`) — all fixed in `src/saml/sp.rs`. Only the final ACS step
> (consuming a real Okta-signed assertion) remains to be exercised against a live IdP.

The **authorization decision** — how audience/role allow-lists and per-route
restrictions actually resolve — is `authorize()` in `src/policy.rs`. It ships as a
fail-closed stub; implement it to encode your allow-listing rules. See its doc for
the trade-offs (empty-list semantics, route-vs-site precedence, AND-vs-OR matching).

## Serving behavior

Every allowed response gets CDN hygiene applied automatically:

- **Cache-Control** is content-aware: filenames carrying a content hash
  (`app.a1b2c3d4.js`) are served `immutable` for a year; `*.html` is `no-cache` (so a
  new SPA shell ships immediately); everything else gets a 1-hour window. ETags and
  `Last-Modified` (via actix `NamedFile`) drive `304` revalidation on top.
- **Compression** (gzip/brotli/zstd) is negotiated from `Accept-Encoding`.
- **Security headers** on every response: `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: strict-origin-when-cross-origin`.
  HSTS is opt-in (`SECURITY_HSTS=true`) since it commits browsers to HTTPS.
- **Missing paths 404 by default** — a missing `/assets/x.js` returns a real 404, not
  the homepage. A site sets `spa = true` in `sites.toml` to fall back to `index.html`
  for extension-less client routes (`/dashboard`); missing *assets* still 404. A
  `dist/404.html`, if present, is served for genuine 404s.

## Docker

The provided `Dockerfile` is multi-stage and builds **with the `saml` feature**, so
the builder installs samael's native chain (xmlsec1/libxml2/openssl + clang) and the
slim runtime carries the matching shared libraries. Building the image is also the
first real compile of the `saml/` module.

```sh
docker build -t cdn:saml .
docker run --rm -p 8080:8080 \
  -e BASE_DOMAIN=example.com \
  -v "$PWD/sites:/srv/sites:ro" \
  cdn:saml
curl -H 'Host: www.localhost' http://127.0.0.1:8080/
```

The container binds `0.0.0.0:8080`, expects the built sites mounted at `/srv/sites`,
runs unprivileged, and ships a `/health` `HEALTHCHECK`. For a lean SSO-less image,
drop `--features saml` from the build and the runtime libs from the final stage.

## What was dropped from gdc

`sqlx` · `argon2` · `ed25519-dalek` · `rand_core` · `uuid` · the game hub · the
admin API · token *minting*. What was kept: the composition root (`main.rs`),
Host-routed serving (`assets.rs`), typed config (`config.rs`), and the error→HTTP
layer (`error.rs`) — plus a new `policy.rs` for access control.
