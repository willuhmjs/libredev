# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# =============================================================================
# libredev control-plane image (spec 19 section 2, BINDING three-stage shape).
#
#   1. site-build   node 22: pnpm install --frozen-lockfile + vite/SvelteKit
#                   build of site/ into site/out (adapter-static).
#   2. rust-build   rust:1-slim: musl static release build of the workspace.
#                   Binary artifacts, migrations, and the control-plane home
#                   tree are staged under /out with uid/gid 1000.
#   3. runtime      distroless/static:nonroot, run as uid 1000. Static musl
#                   binaries need no libc, so the final stage ships no shell.
#
# Versions: versions.env at the repo root is the single source of truth for
# humans and CI. BuildKit cannot source env files, so the ARG defaults below
# MUST be kept in sync with versions.env by hand.
# The Rust toolchain itself is pinned by rust-toolchain.toml (rustup inside
# rust:1-slim resolves it); .cargo/config.toml forces +crt-static for musl.
#
# Port story (spec 31 F7): the control plane publishes exactly one port,
# 3001 (API, web UI, agent endpoints, embedded relay over WSS). Two
# operational listeners exist in addition, both loopback-bound by default:
# the dedicated health listener on 9120 and the Prometheus metrics listener
# on 9121 (metrics off unless LIBREDEV_METRICS_ENABLE=true).
# =============================================================================

ARG NODE_IMAGE=node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e
ARG RUST_IMAGE=rust:1-slim@sha256:bdf548b9314415469f081d13981d641e7720fb716ca288af2006993cdf8fd819
# Coder's agentssh helper requires this exact toolchain; newer Go releases
# break its pinned Tailscale dependency at link time.
ARG GO_IMAGE=golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0
# Debian slim hosts the OpenTofu packaging stage; pinned like the images
# above so a build resolves entirely from local content when the registry
# is slow (tag-only FROM re-resolves over the network on every build).
ARG DEBIAN_IMAGE=debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
ARG DISTROLESS_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
# code-server base for the workspace image; pinned so the lane's workspace
# image builds without re-resolving a floating tag over the network.
ARG CODE_SERVER_IMAGE=codercom/code-server:latest@sha256:b38b1610d4571f3d63ef45ee6382ec5737fc333224f3e2e5a10e53bcead028ea
# OpenTofu shipped in the provisionerd image; keep this default in sync with
# versions.env when bumping the packaging toolchain.
ARG TOFU_VERSION=1.13.2

# -----------------------------------------------------------------------------
# Stage 1: site-build
# -----------------------------------------------------------------------------
FROM ${NODE_IMAGE} AS site-build

WORKDIR /work/site

# Lockfile-first install so the dependency layer survives source-only edits.
# corepack resolves pnpm 11.22.0 from the packageManager field in package.json.
COPY site/package.json site/pnpm-lock.yaml site/pnpm-workspace.yaml ./
RUN --mount=type=cache,target=/pnpm-store \
    corepack enable && \
    pnpm install --frozen-lockfile --store-dir /pnpm-store

COPY site/ ./
RUN corepack enable && pnpm build

# -----------------------------------------------------------------------------
# Stage 2: rust-build
# -----------------------------------------------------------------------------
FROM ${RUST_IMAGE} AS rust-build

# musl-tools provides musl-gcc for x86_64-unknown-linux-musl; build-essential
# provides the C toolchain that ring/quiche build scripts need. Cross-arch
# (aarch64-musl from amd64) is intentionally NOT set up here; use the
# zigbuild recipe documented in .cargo/config.toml for that.
RUN apt-get update && \
    apt-get install -y --no-install-recommends build-essential musl-tools ca-certificates && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY rust-toolchain.toml ./
COPY .cargo/ .cargo/
COPY crates/ crates/
# The server embeds the bundled templates at compile time
# (`include_str!` under `src/templates`), so they must exist in the
# build stage, not just the runtime image.
COPY templates/ templates/
COPY --from=site-build /work/site/out /embed/site

# Build scripts and the embed-site feature consume the staged site through
# this path (spec 19 section 2). The current embed-site feature is only a
# compile-time placeholder; staging these files does not claim that the
# server already serves them. See the runtime stage note.
ENV LIBREDEV_SITE_OUT=/embed/site

# BuildKit resolves TARGETARCH to amd64/arm64; default to the native arch so
# plain `docker build` on either platform works without extra flags.
ARG TARGETARCH
RUN set -eux; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "${arch}" in \
      amd64) echo x86_64-unknown-linux-musl > /tmp/rust-target ;; \
      arm64) echo aarch64-unknown-linux-musl > /tmp/rust-target ;; \
      *) echo "unsupported TARGETARCH: ${arch}" >&2; exit 1 ;; \
    esac; \
    rustup target add "$(cat /tmp/rust-target)"

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    set -eux; \
    target="$(cat /tmp/rust-target)"; \
    cargo build --release --locked --workspace --features embed-site --target "${target}"; \
    out=/out/usr/local/bin; \
    mkdir -p "${out}" /out/usr/share/libredev /out/home/libredev/.config/libredev; \
    install -m 0755 "target/${target}/release/libredev" "${out}/libredev"; \
    install -m 0755 "target/${target}/release/libredev_agent" "${out}/libredev_agent"; \
    cp -a crates/libredev-db/migrations /out/usr/share/libredev/migrations; \
    chown -R 1000:1000 /out/home /out/usr/share/libredev; \
    # Staged separately from /out so the control-plane image stays
    # tofu/provider-free (spec 06); the provisionerd stage copies these.
    # terraform-provider-libredev is in --workspace above; a pure-Rust
    # static binary like the rest.
    pout=/out-provisioner/usr/local/bin; \
    mkdir -p "${pout}" /out/home/libredev/tmp /out/home/libredev/.terraform-plugin-cache; \
    chown -R 1000:1000 /out/home/libredev; \
    install -m 0755 "target/${target}/release/terraform-provider-libredev" "${pout}/terraform-provider-libredev"

# -----------------------------------------------------------------------------
# Stage 2b: tofu - OpenTofu CLI for the provisionerd image
# -----------------------------------------------------------------------------
# Static Go binary, so it runs on distroless unchanged. The download is
# checksum-verified; TOFU_VERSION tracks the packaging pin in versions.env.
FROM ${DEBIAN_IMAGE} AS tofu
ARG TOFU_VERSION
ARG TARGETARCH
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates curl unzip; \
    case "${TARGETARCH:-amd64}" in \
      amd64) arch=amd64 ;; \
      arm64) arch=arm64 ;; \
      *) echo "unsupported TARGETARCH: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    cd /tmp; \
    base="https://github.com/opentofu/opentofu/releases/download/v${TOFU_VERSION}"; \
    curl -fsSLO "${base}/tofu_${TOFU_VERSION}_linux_${arch}.zip"; \
    curl -fsSLO "${base}/tofu_${TOFU_VERSION}_SHA256SUMS"; \
    grep " tofu_${TOFU_VERSION}_linux_${arch}.zip\$" "tofu_${TOFU_VERSION}_SHA256SUMS" > checksums.txt; \
    sha256sum --check checksums.txt; \
    mkdir -p /out/usr/local/bin; \
    unzip -q "tofu_${TOFU_VERSION}_linux_${arch}.zip" tofu; \
    install -m 0755 tofu /out/usr/local/bin/tofu; \
    /out/usr/local/bin/tofu version | head -n 2

# -----------------------------------------------------------------------------
# Stage 3: runtime
# -----------------------------------------------------------------------------
FROM ${DISTROLESS_IMAGE} AS runtime

ARG VERSION=0.1.0
ARG REVISION=unknown
LABEL org.opencontainers.image.title="libredev" \
      org.opencontainers.image.description="libredev control plane (API, web UI, agent endpoints, embedded relay)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="https://github.com/willuhmjs/libredev" \
      org.opencontainers.image.url="https://github.com/willuhmjs/libredev" \
      org.opencontainers.image.licenses="AGPL-3.0-only"

COPY LICENSE /licenses/AGPL-3.0-only
COPY --from=rust-build /out/ /
COPY --from=rust-build /embed/site /embed/site

# The only starter template shipped at launch. The path is a contract with
# the compose seed profile, which runs:
#   libredev templates push docker-local \
#     --directory /usr/local/share/libredev/templates/docker-local
# templates/docker-local is authored by the starter-template lane; this
# COPY intentionally fails the build until that directory exists rather than
# shipping a silently empty template root.
COPY templates/docker-local /usr/local/share/libredev/templates/docker-local

# HOME roots the CLI session/config store; its default location is the XDG
# directory $HOME/.config/libredev (spec 22 config-dir row, spec 11 session
# layout). Helm and compose back it with a volume. The directory is
# pre-created owned by uid 1000 so first-run writes succeed on the read-only
# distroless root; the CLI creates and re-secures it 0700 itself on first
# write, and the server state root follows the same HOME once the config
# crate wires LIBREDEV_DATA_DIRECTORY.
# LIBREDEV_MIGRATIONS_DIR points `libredev server migrate` at the SQL shipped
# in the image (crates/libredev-db resolves this env first; the compile-time
# CARGO_MANIFEST_DIR fallback does not exist in this image).
# LIBREDEV_HEALTHCHECK_ADDRESS / LIBREDEV_METRICS_ADDRESS restate the F7
# binding defaults (health 9120, metrics 9121) so the container documents its
# own operational listeners; LIBREDEV_METRICS_ENABLE keeps metrics off.
# LIBREDEV_URL is the client-side default so a CLI exec'd inside the
# container reaches the local API without a login session; the packaged
# healthcheck overrides it with --url (see below).
# LIBREDEV_SITE_OUT records the staged site path for the runtime stage. The
# embed-site feature is a compile-time placeholder, so this is a pointer, not
# a claim of embedded or directory-served UI (handoff: server lane owns
# site serving in crates/libredev-server).
ENV HOME=/home/libredev \
    LIBREDEV_HTTP_ADDRESS=0.0.0.0:3001 \
    LIBREDEV_MIGRATIONS_DIR=/usr/share/libredev/migrations \
    LIBREDEV_URL=http://127.0.0.1:3001 \
    LIBREDEV_HEALTHCHECK_ADDRESS=127.0.0.1:9120 \
    LIBREDEV_METRICS_ADDRESS=127.0.0.1:9121 \
    LIBREDEV_METRICS_ENABLE=false \
    LIBREDEV_SITE_OUT=/embed/site

# 3001: the one published port (spec 31 F7). The operational listeners are
# deliberately NOT exposed: health (9120) and metrics (9121, only when
# LIBREDEV_METRICS_ENABLE=true) bind to 127.0.0.1 inside the container
# (`metrics::bind_ops_listener` refuses non-loopback binds until an ops
# bearer-token seam exists), so a `-p 9120/9121` mapping can never reach
# them. Probes exec the packaged verb inside the container instead; see
# HEALTHCHECK.
EXPOSE 3001

# distroless/static ships no shell: the probe must exec the packaged verb
# directly. The hidden `server healthcheck` verb GETs /api/v1/health from the
# dedicated health listener (default 127.0.0.1:9120, spec 31 F7) via the
# global --url, not the public port. That listener serves the full sectioned
# report without a session because the loopback bind is itself the boundary
# (`serve_health_listener`), and the verb exits 0 only when the server
# truthfully reports ready. The absence of a probe tool can never read as
# healthy here: exec failures are non-zero by construction.
HEALTHCHECK --interval=15s --timeout=5s --start-period=40s --retries=4 \
    CMD ["/usr/local/bin/libredev", "--url", "http://127.0.0.1:9120", "server", "healthcheck"]

# nonroot, uid 1000 (spec 19): the distroless :nonroot tag defaults to
# 65532, so the numeric override is required, not cosmetic.
USER 1000:1000

# Signal handling: the exec form keeps the binary at PID 1, so `docker stop`'s
# SIGTERM and Ctrl-C's SIGINT both reach `libredev server` directly and enter
# the bounded drain (crates/libredev-server/src/shutdown.rs, spec 17 section
# 2.6): /readyz flips 503 on the first signal, in-flight HTTP gets a 25 s work
# window, and the whole drain is hard-capped at 30 s. Give the runtime a stop
# timeout above the hard cap (`docker stop -t 45`, compose stop_grace_period,
# Helm terminationGracePeriodSeconds) so SIGKILL never lands mid-drain.
ENTRYPOINT ["/usr/local/bin/libredev"]
CMD ["server"]

# -----------------------------------------------------------------------------
# Stage 4a: docker-provider-mirror - the kreuzwerker/docker provider unpacked
# into a filesystem-mirror tree. A no-metadata OpenTofu mirror serves loose
# binaries (the golden-path libredev mirror shape); a stored zip would be
# exec'd verbatim and fail. The provisionerd image serves this through
# LIBREDEV_PROVIDER_MIRROR_DIR, so template init for any docker-provider
# template resolves offline instead of phoning a registry at job time.
# Pinned to the version `~> 3.0` resolves today; bump together with template
# constraints.
# -----------------------------------------------------------------------------
FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc AS docker-provider-mirror
ARG TARGETARCH
ARG DOCKER_PROVIDER_VERSION=3.9.0
ADD https://github.com/kreuzwerker/terraform-provider-docker/releases/download/v${DOCKER_PROVIDER_VERSION}/terraform-provider-docker_${DOCKER_PROVIDER_VERSION}_linux_${TARGETARCH}.zip /tmp/docker-provider.zip
RUN set -eu; \
    dir="/mirror/registry.opentofu.org/kreuzwerker/docker/${DOCKER_PROVIDER_VERSION}/linux_${TARGETARCH}"; \
    mkdir -p "${dir}"; \
    cd /tmp; \
    unzip -q docker-provider.zip; \
    mv "terraform-provider-docker_v${DOCKER_PROVIDER_VERSION}" "${dir}/terraform-provider-docker_v${DOCKER_PROVIDER_VERSION}"; \
    chmod 0755 "${dir}/terraform-provider-docker_v${DOCKER_PROVIDER_VERSION}"

# -----------------------------------------------------------------------------
# Stage 4: provisionerd - the provisioner-capable image (spec 06 "Template
# builds": the OpenTofu runtime belongs to the provisioner, not the server).
# -----------------------------------------------------------------------------
FROM runtime AS provisionerd

# Static binaries on distroless need no libc; both land in PATH so bridge
# discovery (which/tofu) finds OpenTofu without extra configuration.
COPY --from=tofu --chown=1000:1000 /out/usr/local/bin/tofu /usr/local/bin/tofu
COPY --from=rust-build --chown=1000:1000 /out-provisioner/usr/local/bin/terraform-provider-libredev /usr/local/bin/terraform-provider-libredev
COPY --from=docker-provider-mirror --chown=1000:1000 /mirror/ /usr/share/libredev/provider-mirror/

# LIBREDEV_PROVIDER_BIN makes `provisioner daemon` hand the bundled provider
# to the bridge as a raw-binary mirror source (the golden-path mechanism,
# scripts/gate-golden.sh + tests/golden_path); unset it and the bridge falls
# back to registry resolution, which fails offline. The plugin cache and temp
# directories are pre-created under HOME (owned by uid 1000) because the
# distroless root filesystem has no writable /tmp guarantee.
# LIBREDEV_TOFU_BIN restate the in-PATH binary for explicit overrides.
# LIBREDEV_PROVIDER_MIRROR_DIR adds the baked tree as a catch-all mirror, so
# third-party providers resolve offline at job time.
ENV LIBREDEV_TOFU_BIN=/usr/local/bin/tofu \
    LIBREDEV_PROVIDER_BIN=/usr/local/bin/terraform-provider-libredev \
    LIBREDEV_PROVIDER_MIRROR_DIR=/usr/share/libredev/provider-mirror \
    LIBREDEV_PLUGIN_CACHE_DIR=/home/libredev/.terraform-plugin-cache \
    TMPDIR=/home/libredev/tmp

# The inherited HEALTHCHECK probes the server health endpoint, which this
# container never serves; the daemon's own liveness listener is not what the
# probe verb checks. Disable it so container health means "process up".
HEALTHCHECK NONE

LABEL org.opencontainers.image.title="libredev-provisionerd" \
      org.opencontainers.image.description="libredev provisioner daemon (control-plane binary + OpenTofu + provider bundle)"

ENTRYPOINT ["/usr/local/bin/libredev"]
CMD ["provisioner", "daemon"]

# -----------------------------------------------------------------------------
# Stage 5: workspace-image - code-server, Node/npm, loopback SSH, and the
# packaged agent binaries. The deployment agent bootstrap
# (LIBREDEV_AGENT_SCRIPT_<OS>_<ARCH>, spec 20 section 5.5) execs
# libredev_agent directly from here, so the agent needs no network fetch.
# -----------------------------------------------------------------------------
# Build only Coder's agentssh wrapper, not the Coder control plane. The Go
# module pins Coder v2.40.3 and its required fork replacements.
FROM ${GO_IMAGE} AS workspace-ssh-build
WORKDIR /src
COPY deploy/workspace/coder-ssh/go.mod deploy/workspace/coder-ssh/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    GOTOOLCHAIN=local go mod download
COPY deploy/workspace/coder-ssh/main.go ./
ARG TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    set -eux; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    mkdir -p /out; \
    GOTOOLCHAIN=local CGO_ENABLED=1 GOOS=linux GOARCH="${arch}" \
        go build -trimpath -ldflags='-s -w' -o /out/libredev-coder-ssh .

FROM ${NODE_IMAGE} AS workspace-node

FROM ${CODE_SERVER_IMAGE} AS workspace-image

# Coder's agentssh server runs unprivileged on loopback. The control plane
# authorizes every tunnel before bytes reach this listener.
COPY --from=workspace-ssh-build /out/libredev-coder-ssh /usr/local/bin/libredev-coder-ssh
COPY deploy/workspace/ssh-start.sh /usr/local/bin/libredev-workspace-ssh

# The code-server base bundles its own Node runtime but does not expose node,
# npm, or npx to workspace shells. Copy the pinned Node 22 userland beside it
# so templates can offer a real Node/npm workspace without a startup download.
COPY --from=workspace-node /usr/local/bin/node /usr/local/bin/node
COPY --from=workspace-node /usr/local/bin/npm /usr/local/bin/npm
COPY --from=workspace-node /usr/local/bin/npx /usr/local/bin/npx
COPY --from=workspace-node /usr/local/bin/corepack /usr/local/bin/corepack
COPY --from=workspace-node /usr/local/lib/node_modules /usr/local/lib/node_modules

# Static musl binaries from the workspace build; the image's shell, PATH, and
# non-root default user (uid 1000) carry the runtime expectations.
COPY --from=rust-build /out/usr/local/bin/libredev /usr/local/bin/libredev
COPY --from=rust-build /out/usr/local/bin/libredev_agent /usr/local/bin/libredev_agent

# code-server ships regular npm/npx files. Replace them explicitly with the
# pinned Node symlinks; copying over the existing files leaves npm resolving
# ../lib/cli.js relative to /usr/local/bin instead of its package directory.
USER root
RUN chmod 0755 /usr/local/bin/libredev-coder-ssh /usr/local/bin/libredev-workspace-ssh && \
    rm -f /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack && \
    ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm && \
    ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx && \
    ln -s ../lib/node_modules/corepack/dist/corepack.js /usr/local/bin/corepack
USER 1000
