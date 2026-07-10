# CLAUDE.md — cdn

A generalized, host-routed static site server with per-site access control, written
in Rust (actix-web, edition 2024). One binary serves many static SPAs, each selected
by `Host` header, each optionally gated behind SSO or a verified JWT. It is the
serving spine of the sibling `gamedevcompany` (gdc) project, lifted out and made
reusable — **no database, no application logic**: you point it at a folder of built
`dist/`s and describe who-may-see-what in a TOML manifest.

## What this is (and is NOT)

- IS: a Host→site static file server + an access-control layer (public / JWT / SAML SSO).
- IS NOT: an app server, a user store, or a token *issuer* for other services. The
  only tokens it mints are its **own** session cookies (see Sessions below).
- Lineage: distilled from gdc. Kept gdc's composition-root shape, Host routing, typed
  config, and error→HTTP layer. Dropped gdc's sqlx/argon2/ed25519-dalek/uuid/game
  hub/admin API/token-minting.

## Architecture / module map

```
src/
  main.rs      Composition root. Bootstraps: env → tracing → config → verify key →
               policy manifest → (saml SP) → HttpServer. Route registration ORDER
               is load-bearing (see Gotchas).
  config.rs    Parse-once-at-the-edge: all env::var reads live here → typed Config
               (+ nested SamlConfig). Nothing else reads the environment.
  error.rs     AppError enum + actix ResponseError impl → HTTP status + JSON body.
  state.rs     AppState { config, verify_key: Option<VerifyKey>, policies }. Shared
               via web::Data (Arc). Deliberately holds NO samael types.
  assets.rs    Host-routed serving + THE access gate. resolve_site() → authenticate()
               → policy::decide() → serve file / SPA fallback. Path-traversal safe.
  policy.rs    Per-site access manifest (SitePolicy) + decide()/authorize(). THE
               extensible heart. Single-role, deny-all/fail-closed allow-lists.
  identity.rs  ALWAYS compiled. Pure SSO-identity → Claims policy (role_for_groups,
               claims_for_identity, SESSION_AUDIENCE). Kept out of saml/ so the
               group→role logic is unit-tested without xmlsec1; saml/claims.rs adapts.
  session.rs   HS256 signed session cookie: mint/verify/build_cookie. Pure Rust,
               ALWAYS compiled. Carries every post-SSO request.
  auth/
    keys.rs    VerifyKey: load the upstream issuer's Ed25519 PUBLIC key (PEM).
               Verify-only — no private key, no generation.
    jwt.rs     Claims struct (shared by session + upstream) + EdDSA verify + bearer
               token extraction.
  saml/        #[cfg(feature = "saml")] — the ONLY samael-dependent code.
    sp.rs      samael adapter: build SP from Okta metadata, login_url, validate.
               All direct samael contact isolated here.
    routes.rs  /saml/{metadata,login,acs,logout}.
    claims.rs  extract() (mechanical) + map_to_claims() — a thin adapter over
               identity.rs (the group→role policy lives there, always compiled).
```

## Request pipeline

```
GET  x.example.com/path
  → resolve_site()        Host subdomain → "x"  (apex/invalid → DEFAULT_SITE)
  → authenticate()        session cookie (HS256) OR upstream Bearer (EdDSA) → Option<Claims>
  → policy::decide()      Allow | Unauthorized | Forbidden, from sites.toml
      Allow        → serve  sites/x/dist/path   (SPA-fallback to index.html)
      Unauthorized → browser (Accept: text/html) + saml → 302 /saml/login
                     otherwise → 401
      Forbidden    → 403
```

## Key design decisions (and why) — do not silently reverse these

- **Subdomain-only routing.** `Host: x.<BASE_DOMAIN>` → `sites/x`. `.localhost` is
  also accepted in dev. No custom-domain map, no path-prefix routing (chosen).
- **Disk-only serving.** No S3 origin (disk only, chosen). But responses DO get CDN
  hygiene: negotiated compression (`Compress`), per-file `Cache-Control`
  (content-hash → immutable, HTML → no-cache, else 1h) + actix ETags, and always-on
  security headers (nosniff / `X-Frame-Options: SAMEORIGIN` / referrer-policy; HSTS via
  `SECURITY_HSTS`). Misses 404 by default (or `dist/404.html`); `spa = true` opts a
  site into `index.html` fallback for extension-less routes. See `assets.rs`.
- **Verify-only upstream JWT.** The CDN checks tokens minted elsewhere (gdc) using
  only a public key. Audience/role checks are NOT done in the JWT layer — they're
  pushed into `policy.rs` so each site scopes its own audiences.
- **SAML terminates IN the CDN.** It is the SAML Service Provider for a **single
  global Okta IdP**. On success it mints its OWN session — the CDN reacquires a
  minting role, but only for sessions it also verifies.
- **Session = stateless HS256 cookie.** Reuses the existing `jsonwebtoken` dep (HMAC
  needs no crypto provider), so NO new deps and NO native libs. Trade-off: cannot
  revoke before expiry → keep `SESSION_TTL_SECS` short. A server-side store would
  slot into `session.rs` if instant logout is ever needed.
- **SAML is a feature, not a hard dep.** `samael` (+ native xmlsec1/libxml2/openssl)
  is `optional`, behind `--features saml`, so the base build stays pure-Rust and
  compiles anywhere. Only `saml/sp.rs` + `saml/routes.rs` touch samael.

## Build & run

```sh
make run        # cargo run — base build (no SSO)
make check      # cargo check
make clippy     # -D warnings
make ci         # fmt-check + check + clippy
cargo build --features saml   # SSO build — needs native deps first (below)
```

Base build is pure-Rust and compiles with no system packages. The `saml` feature
needs: `brew install pkg-config libxml2 xmlsec1 openssl` (libclang already present on
the dev box). Config is via env / `.env` (dotenvy) — see `.env.example` for every var.

## Current state

- Base build: **compiles clean, 44 unit tests green, `make ci` passes.** Tests cover
  the security-critical pure functions (path-traversal `safe_join`, `is_valid_label`,
  subdomain resolution, the `policy::decide` truth table, session mint/verify, JWT
  verify incl. an algorithm-confusion forgery test). `authorize()` additionally
  verified end-to-end by driving the server with real EdDSA Bearer tokens.
- `saml/` module: **compiles AND runs** — verified by building the Docker image
  (`--features saml`) and booting it (`/saml/metadata`, `/saml/login` → 302 with a real
  `SAMLRequest`, browser SSO redirect on a private site). The `samael` 0.0.22 API
  differed from docs in three spots, now fixed in `saml/sp.rs`: `ServiceProviderBuilder`
  `.key()` takes openssl `PKey<Private>` (load via `PKey::private_key_from_pem`);
  `.certificate()` takes `samael::crypto::CertificateDer` (from the cert's DER bytes);
  and there is no `EntityDescriptor::to_xml` — `metadata_xml()` now hand-builds the SP
  metadata. Still unexercised: the ACS step consuming a real Okta-signed assertion.
- **`--features saml` needs native deps** the base build does not: `pkg-config`,
  `libxml2`, `xmlsec1`, `openssl` (+ `clang`/`libclang` for bindgen). The dev box has
  `libxmlsec1` via brew but is missing `pkg-config`, so local `--features saml` fails at
  the pkg-config step — **build/verify the SAML feature via `docker build` instead**
  (the Dockerfile installs the chain in its builder stage).
- Dead-code warnings are handled with **scoped `#[allow]`s**, not a relaxed lint:
  `error::NotFound` (Track C) has a plain `#[allow(dead_code)]` + TODO; the
  SAML-feature-only symbols (`session::mint`/`build_cookie`/`clear_cookie`, the
  `SamlConfig` fields, `Config::cookie_secure`) use
  `#[cfg_attr(not(feature = "saml"), allow(dead_code))]` so the lint stays strict when
  SAML *is* compiled. Remove an `#[allow]` the moment its symbol gets a real caller.

## The two former stubs — NOW IMPLEMENTED

Both are done (semantics confirmed with the user: single coarse role, empty allow-list
= deny-all/fail-closed). Do NOT revert these to stubs.

1. `policy.rs::authorize()` — site gate (private-only; both-empty ⇒ deny), route gate
   (narrows, never widens), `matches_lists` = AND across *constrained* dimensions
   (empty dimension = unconstrained). `decide()` uses `route_gates()` so a route that
   declares allow-lists implies `require_auth`.
2. `saml/claims.rs::map_to_claims()` — a thin adapter that reads the Okta `groups`
   attribute and delegates the real group→role / audience policy to the always-compiled
   `identity.rs` (`role_for_groups` + `claims_for_identity`, fixed `aud = "cdn-session"`).
   The policy lives outside `saml/` on purpose so it is unit-tested without `xmlsec1`.
   Admin groups come from `SAML_ADMIN_GROUPS`.

## Gotchas / conventions

- **Route registration order is load-bearing.** `assets::configure` installs a
  `default_service` catch-all and MUST be registered LAST in `main.rs`. `/health` and
  `/saml/*` are registered before it; anything after it would be shadowed (actix is
  first-match-wins).
- **`is_valid_label()` (assets.rs) is double-duty:** DNS-label validation AND the
  path-traversal guard. A valid label can't contain `.`/`/`/`..`, so it can never
  escape `sites_dir`. Keep it strict.
- **A valid-but-nonexistent subdomain resolves to that site name and 404s** ("not
  built"), it does NOT fall back to `DEFAULT_SITE`. Only the apex / invalid labels
  fall back. Same behavior as gdc — intentional.
- **House style: heavy explanatory doc comments.** Every module opens with `//!`
  explaining the WHY, not just the what. Match this density; it's the codebase's
  defining convention (inherited from gdc). Edition 2024 idioms (let-chains) are used.
- **Config: never call `env::var` outside `config.rs`.** Add a typed field instead.
- **Verify changes by driving the server**, not just `cargo check`: `make run`, then
  `curl -H 'Host: <site>.localhost' ...`. Use a throwaway `sites/<name>/dist/` (the
  `sites/` dir is gitignored). Kill lingering `target/debug/cdn` before rebinding.

## Repo status

Git repo initialized; `main` has the initial commit. Cargo.lock IS committed (this is
a binary crate). `.env`, `sites/`, `sites.toml`, `keys/`, `target/` are gitignored.
**Never** add Claude/Anthropic attribution to commits or PRs (per global rules).
