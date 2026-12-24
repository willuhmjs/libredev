//! Owner-readable OIDC claims response.
//!
//! The endpoint returns the merged claims document itself, not an envelope
//! with a `claims` property. Flattening the map preserves that wire shape,
//! including the empty-object response when no claims are stored.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The authenticated user's merged OIDC claims, serialized as a top-level
/// JSON object (`GET /users/me/oidc-claims`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct OidcClaimsResponse {
    #[serde(flatten)]
    pub claims: Map<String, Value>,
}

impl OidcClaimsResponse {
    #[must_use]
    pub fn new(claims: Map<String, Value>) -> Self {
        Self { claims }
    }

    #[must_use]
    pub fn into_claims(self) -> Map<String, Value> {
        self.claims
    }
}

impl From<Map<String, Value>> for OidcClaimsResponse {
    fn from(claims: Map<String, Value>) -> Self {
        Self::new(claims)
    }
}

impl From<OidcClaimsResponse> for Value {
    fn from(response: OidcClaimsResponse) -> Self {
        Self::Object(response.claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn response_is_the_claims_object_without_an_envelope() {
        let response: OidcClaimsResponse = serde_json::from_value(json!({
            "sub": "subject-1",
            "email_verified": true,
            "groups": ["engineering", "ops"],
            "profile": {"name": "Ada"}
        }))
        .expect("decode claims object");

        assert_eq!(response.claims["sub"], json!("subject-1"));
        assert_eq!(response.claims["groups"], json!(["engineering", "ops"]));
        assert_eq!(
            serde_json::to_value(response).expect("encode claims"),
            json!({
                "sub": "subject-1",
                "email_verified": true,
                "groups": ["engineering", "ops"],
                "profile": {"name": "Ada"}
            })
        );
    }

    #[test]
    fn empty_claims_decode_as_an_empty_top_level_object() {
        let response: OidcClaimsResponse = serde_json::from_str("{}").expect("decode empty claims");
        assert!(response.claims.is_empty());
        assert_eq!(serde_json::to_string(&response).expect("encode"), "{}");
    }

    #[test]
    fn response_rejects_a_non_object_claims_document() {
        assert!(serde_json::from_value::<OidcClaimsResponse>(json!([])).is_err());
        assert!(serde_json::from_value::<OidcClaimsResponse>(json!("claims")).is_err());
    }
}
