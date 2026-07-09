# syntax=docker/dockerfile:1
# ─────────────────────────────────────────────────────────────────────────────
# cdn — multi-stage image, built WITH the `saml` feature.
#
# The base CDN is pure-Rust and needs no system packages, but this image opts into
# SSO, so the builder installs samael's native chain (xmlsec1 + libxml2 + openssl,
# plus clang for bindgen) and the runtime carries the matching shared libraries.
# Building this image is therefore also the first real compile of the `saml/` module.
# For a lean, SSO-less image, drop `--features saml` from the build and the runtime
# libs from the final stage.
# ─────────────────────────────────────────────────────────────────────────────

# ── Builder ──────────────────────────────────────────────────────────────────
FROM rust:1-bookworm AS builder

# samael binds these at build time: pkg-config to locate them, the -dev packages for
# headers, and clang/libclang for bindgen to generate the FFI bindings.
RUN apt-get update && apt-get install -y --no-install-recommends \
        pkg-config \
        libxml2-dev \
        libxmlsec1-dev \
        libssl-dev \
        clang \
        libclang-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# Layer-cache the (slow) dependency build: compile deps against a stub main, then
# recompile only the bin crate once the real sources are copied in.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release --features saml \
    && rm -rf src

COPY src ./src
# Bust cargo's cached stub build so the real binary is compiled.
RUN touch src/main.rs \
    && cargo build --release --features saml \
    && strip target/release/cdn

# ── Runtime ──────────────────────────────────────────────────────────────────
FROM debian:bookworm-slim AS runtime

# Runtime shared libs for the xmlsec1 XML-DSig validation (openssl backend), plus CA
# certs for outbound TLS and curl for the container HEALTHCHECK.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libxml2 \
        libxmlsec1 \
        libxmlsec1-openssl \
        libssl3 \
        ca-certificates \
        curl \
    && rm -rf /var/lib/apt/lists/*

# Run unprivileged.
RUN useradd --system --uid 10001 --home /app --shell /usr/sbin/nologin appuser
WORKDIR /app

COPY --from=builder /build/target/release/cdn /usr/local/bin/cdn

# Container defaults: bind all interfaces (127.0.0.1 would be unreachable from outside
# the container) and expect the built sites mounted at /srv/sites.
ENV BIND_ADDR=0.0.0.0:8080 \
    SITES_DIR=/srv/sites \
    RUST_LOG=info
EXPOSE 8080

USER appuser

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/health || exit 1

ENTRYPOINT ["cdn"]
