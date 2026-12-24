//! Wire contracts for the prebuild authorization DTOs.

use libredev_types::templates::{
    PresetInvalidationView, ReconciliationRequest, ReconciliationView,
};
use serde_json::json;

#[test]
fn reconciliation_dtos_use_required_non_nullable_snake_case_fields() {
    let view = ReconciliationView {
        reconciliation_paused: true,
    };
    let view_json = json!({"reconciliation_paused": true});
    assert_eq!(
        serde_json::to_value(&view).expect("serialize view"),
        view_json
    );
    assert_eq!(
        serde_json::from_value::<ReconciliationView>(view_json).expect("decode view"),
        view
    );

    let request = ReconciliationRequest { paused: false };
    let request_json = json!({"paused": false});
    assert_eq!(
        serde_json::to_value(&request).expect("serialize request"),
        request_json
    );
    assert_eq!(
        serde_json::from_value::<ReconciliationRequest>(request_json).expect("decode request"),
        request
    );

    for body in [
        json!({}),
        json!({"paused": null}),
        json!({"paused": "false"}),
    ] {
        assert!(
            serde_json::from_value::<ReconciliationRequest>(body).is_err(),
            "paused must be a required JSON boolean"
        );
    }
    for body in [
        json!({}),
        json!({"reconciliation_paused": null}),
        json!({"reconciliation_paused": "true"}),
    ] {
        assert!(
            serde_json::from_value::<ReconciliationView>(body).is_err(),
            "reconciliation_paused must be a required JSON boolean"
        );
    }
}

#[test]
fn preset_invalidation_view_uses_a_uuid_and_required_utc_datetime() {
    let preset_id = "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55"
        .parse()
        .expect("preset uuid");
    let invalidated_at = "2026-12-23T12:34:56Z"
        .parse()
        .expect("invalidated timestamp");
    let view = PresetInvalidationView {
        preset_id,
        invalidated_at,
    };
    let row = json!({
        "preset_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
        "invalidated_at": "2026-12-23T12:34:56Z"
    });
    assert_eq!(serde_json::to_value(&view).expect("serialize view"), row);
    assert_eq!(
        serde_json::from_value::<PresetInvalidationView>(row).expect("decode view"),
        view
    );

    for body in [
        json!({"invalidated_at": "2026-12-23T12:34:56Z"}),
        json!({"preset_id": null, "invalidated_at": "2026-12-23T12:34:56Z"}),
        json!({"preset_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55", "invalidated_at": null}),
    ] {
        assert!(
            serde_json::from_value::<PresetInvalidationView>(body).is_err(),
            "preset_id and invalidated_at must be required and non-null"
        );
    }
}
