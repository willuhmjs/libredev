# Development recipes. CI wires the same checks in .github/workflows/ci.yml.
#
# Runtime defaults (spec 22 sections 3.2 and 3.9), authoritative until
# libredev-config lands the typed ServerConfig:
#   binaries:      `libredev` (crates/libredev-cli), `libredev_agent` (crates/libredev-agent)
#   control plane: LIBREDEV_HTTP_ADDRESS default 127.0.0.1:3001 (containers publish 0.0.0.0:3001)
#   health:        127.0.0.1:9120 (dedicated listener)
#   metrics:       127.0.0.1:9121 (separate listener, disabled by default)
#   edge health:   127.0.0.1:9121; provisioner health: 127.0.0.1:9122
#   relay QUIC UDP 3340 reserved post-v1 (config-only); v1 relay rides the
#   control-plane WSS at /api/v1/relay/ws

default: fmt-check lint test

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all --check

lint:
	cargo clippy --workspace --all-targets -- -D warnings

test:
	cargo test --workspace

build:
	cargo build --workspace --locked

deny:
	cargo deny check

check: fmt-check lint build test

# Comprehensive local verification. Hosted CI intentionally runs only the
# executable test suites to conserve runner minutes; this recipe keeps the
# additional local lint, formatting, build, and golden-path checks available.
ci: fmt-check lint
	cargo run --locked -p xtask -- openapi --check
	cargo test --workspace
	pnpm --dir site install --frozen-lockfile
	pnpm --dir site check
	pnpm --dir site test
	pnpm --dir site lint
	pnpm --dir site format:check
	pnpm --dir site build
	pnpm --dir e2e install --frozen-lockfile
	pnpm --dir e2e exec tsc --noEmit
	pnpm --dir e2e exec playwright install chromium
	pnpm --dir e2e test

ci-golden:
	scripts/gate-golden.sh

build-musl:
	cargo build --release --locked --workspace --target x86_64-unknown-linux-musl
	cargo build --release --locked --workspace --target aarch64-unknown-linux-musl

clean:
	cargo clean
