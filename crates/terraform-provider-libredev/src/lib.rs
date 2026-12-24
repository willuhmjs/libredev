//! Bundled `libredev/libredev` provider for OpenTofu/Terraform (spec 20
//! sections 5.4 and 5.5). The bridge materializes this binary into a
//! `filesystem_mirror` (see `libredev_provisioner_terraform::provider`); this
//! crate is the plugin process the CLI launches against it.
//!
//! Protocol and design decisions, stated loudly because each one was a fork
//! in the road:
//!
//! 1. **Protocol version: tfplugin6, minor 6.10.** The vendored
//!    `proto/tfplugin6/tfplugin6.proto` is the verbatim copy shipped by
//!    `OpenTofu` v1.12/v1.13 (`docs/plugin-protocol/tfplugin6.10.proto` at tag
//!    `v1.13.0`, byte-identical to `main` at vendoring time). The handshake
//!    advertises major version 6 only; newer clients simply never invoke the
//!    RPCs we stub out as unsupported, and older clients (`OpenTofu` >= 1.6,
//!    which all speak 6.x) are unaffected by the superset of messages.
//! 2. **Codegen: build.rs + `tonic-prost-build` with vendored `protoc`.**
//!    This is the exact pattern already proven in this workspace by
//!    `crates/libredev-proto/build.rs` (no system `protoc` needed), so
//!    hand-writing prost message structs and service traits was rejected.
//!    The generated `provider_server::Provider` trait forces every RPC in
//!    the vendored file to be answered explicitly, which is what keeps the
//!    unsupported surface honest (see `unsupported` and the stub methods in
//!    `service`).
//! 3. **msgpack: hand-rolled minimal codec (`msgpack` module).** Protocol 6
//!    mandates msgpack for all `DynamicValue` state payloads. The workspace
//!    has no msgpack crate and adding `rmp`/`rmpv` was rejected to keep the
//!    dependency surface (and `Cargo.lock`) unchanged. The codec covers the
//!    narrow schema defined in `schemas`: nil, bool, int/uint/float, string,
//!    binary, array, string-keyed map, and the cty "unknown" extension
//!    (extension type 0, payload `[0x00]`, per go-cty `cty/msgpack`). Sensitive
//!    marks (extension type 0 with a payload prefix, also per go-cty) are
//!    decoded defensively; protocol 6 requires core to strip marks before
//!    calling providers, so encoding them is intentionally unsupported.
//! 4. **Transport: gRPC bound to `127.0.0.1` only, under go-plugin
//!    auto-MTLS.** When the launcher exports `PLUGIN_CLIENT_CERT` (`OpenTofu`
//!    and Terraform both do), the plugin serves mutual TLS with a
//!    per-session self-signed leaf announced as `1|6|tcp|<addr>|grpc|<b64
//!    DER>` for the client to pin, and verifies any client certificate
//!    presented against that PEM (presence optional per decision C19, the
//!    product's sole carve-out: the ring backend cannot verify go-plugin's
//!    P-521 client keys and we cannot re-mint them; the loopback bind and
//!    the client-pinned leaf carry the authentication weight, and binding
//!    beyond loopback reopens C19). Plaintext is served
//!    only for launchers that export no client certificate; the socket
//!    never leaves loopback.
//! 5. **Handshake cookie.** `TF_PLUGIN_MAGIC_COOKIE` is validated against the
//!    public, permanently fixed value shared by Terraform and `OpenTofu`
//!    ("The magic cookie values should NEVER be changed",
//!    `opentofu/opentofu/internal/plugin/plugin.go`, `Handshake`). The value
//!    is a shared public constant, not a secret.
//! 6. **Agent tokens are minted locally** via `libredev-agent-token` as
//!    `ldv_ag_<id12>_<secret43>` and stored *plaintext* in resource state
//!    (spec 18 section 1.15 tradeoff; the bridge injects the token into the
//!    workspace container, spec 20 section 5.5). No root key reaches this
//!    provider: hashing happens control-plane side at projection time, so the
//!    provider never derives `auth_token_hash`. `id` is a `UUIDv7` generated at
//!    apply time. The three offline attachment resources of spec 20
//!    section 5.5 (`libredev_agent_instance`, `libredev_app`,
//!    `libredev_metadata`) follow the same rule in `attachments`: they mint
//!    a `UUIDv7` `id` at apply, echo their configuration, and the control
//!    plane reads them back from plan/state JSON through
//!    `libredev_provisioner_terraform::extract`.
//! 7. **Data sources read the bridge's environment, never the network.**
//!    `libredev_workspace`, `libredev_workspace_owner`, `libredev_provisioner`,
//!    and `libredev_parameter` (spec 20 section 3.3) resolve entirely from the
//!    `LIBREDEV_*` variables `libredev_provisioner_terraform::env::JobContext`
//!    injects into this process, matching the reference provider's semantics
//!    including its placeholder defaults (see `datasources`). Workspace tags
//!    and script-order rules are also offline declaration reads. Script and env
//!    resources have offline lifecycles in `lifecycle`; external auth remains
//!    deliberately deferred in `unsupported`, and `libredev_devcontainer` is
//!    implemented in `devcontainer` per spec 38.

pub mod agent;
pub mod attachments;
pub mod datasources;
pub mod devcontainer;
pub mod external_agent;
pub mod handshake;
pub mod lifecycle;
pub mod msgpack;
pub mod schemas;
pub mod service;
pub mod unsupported;

/// Generated tfplugin6 protocol types and the gRPC server harness.
pub mod proto {
    // Prost and tonic emit style-heavy documentation and service boilerplate.
    #![allow(clippy::all, clippy::pedantic)]

    tonic::include_proto!("tfplugin6");
}

/// Build an error diagnostic with no attribute path.
#[must_use]
pub fn error_diagnostic(
    summary: impl Into<String>,
    detail: impl Into<String>,
) -> proto::Diagnostic {
    proto::Diagnostic {
        severity: proto::diagnostic::Severity::Error as i32,
        summary: summary.into(),
        detail: detail.into(),
        attribute: None,
    }
}

/// Build an error diagnostic pointing at one top-level attribute.
#[must_use]
pub fn attribute_diagnostic(
    summary: impl Into<String>,
    detail: impl Into<String>,
    attribute: &str,
) -> proto::Diagnostic {
    proto::Diagnostic {
        attribute: Some(proto::AttributePath {
            steps: vec![proto::attribute_path::Step {
                selector: Some(proto::attribute_path::step::Selector::AttributeName(
                    attribute.to_owned(),
                )),
            }],
        }),
        ..error_diagnostic(summary, detail)
    }
}
