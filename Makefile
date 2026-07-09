# cdn · developer Makefile.  Override any var inline:  make run BIND_ADDR=0.0.0.0:9000

BIND_ADDR   ?= 127.0.0.1:8080
BASE_DOMAIN ?= example.com
SITES_DIR   ?= sites
DEFAULT_SITE?= www
RUST_LOG    ?= info,cdn=debug

export BIND_ADDR BASE_DOMAIN SITES_DIR DEFAULT_SITE RUST_LOG

.DEFAULT_GOAL := help
.PHONY: help run build release check clippy fmt fmt-check ci

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

run: ## Run the dev server (serves from ./$(SITES_DIR))
	cargo run

build: ## Debug build
	cargo build

release: ## Optimised single-binary build
	cargo build --release

check: ## Fast type-check
	cargo check

clippy: ## Lint (warnings as errors)
	cargo clippy --all-targets -- -D warnings

fmt: ## Format in place
	cargo fmt

fmt-check: ## Verify formatting (CI)
	cargo fmt --check

ci: fmt-check check clippy ## Full local gate
	@echo "✓ CI gate passed"
