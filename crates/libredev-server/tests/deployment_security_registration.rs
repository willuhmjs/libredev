//! Gate 86 registration gate for the additive-CSP projection
//! (`reports/additive-csp-policy-configuration.md`, lane report
//! `reports/deployment-security-config-integration.md`). These tests pin the
//! router-level outcome of the boot registration: with no configured
//! additions the emitted header stays byte-identical to the fixed baseline,
//! and only a boot-validated `AppState::csp_additions` projection changes
//! it. The parse/composition grammar itself is owned (and tested) by
//! `middleware::csp`; the boot refusal for invalid lists is tested in the
//! boot module.

use axum::{Router, body::Body, http::Request};

use libredev_config::Deployment;
use libredev_server::{AppState, middleware::csp::AdditiveCspPolicy, middleware::security_headers::CSP, router};
use tower::ServiceExt;

async fn csp_header(state: AppState) -> String {
    let app: Router = router::base_router(state);
    let response = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("healthz request"),
        )
        .await
        .expect("the probe answers");
    response
        .headers()
        .get(axum::http::header::CONTENT_SECURITY_POLICY)
        .expect("security headers stamp the CSP on every response")
        .to_str()
        .expect("CSP is ascii")
        .to_owned()
}

#[tokio::test]
async fn empty_additions_keep_the_baseline_header_byte_identical() {
    let state = AppState::new(Deployment::default());
    assert!(state.csp_additions.is_none(), "state fixtures install nothing");
    assert_eq!(
        csp_header(state).await,
        CSP,
        "an unconfigured deployment must emit the pre-lane header unchanged"
    );
}

#[tokio::test]
async fn installed_additions_widen_script_src_and_keep_the_baseline() {
    let state = AppState::new(Deployment::default());
    let mut state = state;
    // Boot would have parsed and composed this before installation; the
    // router must not re-derive it from raw configuration strings.
    state.csp_additions =
        Some(AdditiveCspPolicy::new(["script-src https://cdn.example.com"]).expect("valid entry"));
    let header = csp_header(state).await;
    assert!(
        header.contains("https://cdn.example.com"),
        "the addition must reach the header: {header}"
    );
    assert!(header.contains("default-src 'self'"), "baseline kept: {header}");
    assert_ne!(header, CSP);

    // The uninstalled state (same process, second router) is untouched:
    // the projection is per-state, not process-global.
    assert_eq!(csp_header(AppState::new(Deployment::default())).await, CSP);
}
