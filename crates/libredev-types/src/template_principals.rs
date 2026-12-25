//! Eligible-principal discovery for the template ACL sharing panel.
//!
//! Pinned against `crates/libredev-server/src/templates/sharing.rs`: the
//! restricted picker behind `GET /templates/{template_id}/permissions/principals`
//! (template `update` authority, template `manage` token scope). The route
//! answers which principals a caller could hand template grants to, so its
//! rows are a deliberately narrower projection than the general user
//! directory: an id, a handle, and a display name per principal — never
//! email, activity timestamps, roles, organization memberships, or quota
//! fields. Rows are constructed server-side to the mutation-eligibility
//! rule (active non-system members of the template's organization; live
//! groups of that organization), so every row shown can actually be
//! granted.
//!
//! Pagination is the same bounded keyset the user directory uses: `limit`
//! within `1..=TEMPLATE_PRINCIPALS_MAX_PAGE_SIZE` (default
//! [`TEMPLATE_PRINCIPALS_DEFAULT_PAGE_SIZE`]), `after` an opaque cursor
//! (the last row's id), and a `q` search capped at
//! [`TEMPLATE_PRINCIPALS_MAX_SEARCH_LEN`] characters.

use serde::{Deserialize, Serialize};

use crate::{Id, wire_enum};

wire_enum! {
    /// Which principal table a picker row comes from. The wire values are
    /// the same `user` / `group` spellings the permission grant rows use,
    /// so a candidate feeds straight into a `PermissionMutation`.
    TemplatePrincipalKind { User, Group }
}

impl TemplatePrincipalKind {
    /// Wire spelling of this kind (`unknown` is never emitted).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Group => "group",
            Self::Unknown => "unknown",
        }
    }
}

/// Default `limit` when the request omits one.
pub const TEMPLATE_PRINCIPALS_DEFAULT_PAGE_SIZE: u32 = 20;
/// Largest accepted `limit`; the picker pages are small by design.
pub const TEMPLATE_PRINCIPALS_MAX_PAGE_SIZE: u32 = 50;
/// Upper bound on the `q` search term (characters after trimming).
pub const TEMPLATE_PRINCIPALS_MAX_SEARCH_LEN: usize = 64;

/// One picker row: the restricted projection described in the module
/// docs. `name` is the username (users) or group name; `display_name` is
/// the full name (users) or group display name and may be empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EligiblePrincipal {
    /// `"user"` or `"group"` — matches the grant document's
    /// `principal_type`, so a selection needs no remapping on PUT/DELETE.
    pub principal_type: TemplatePrincipalKind,
    /// Principal row id, ready to use as `principal_id`.
    #[cfg_attr(feature = "utoipa", schema(value_type = Uuid))]
    pub principal_id: Id,
    /// Username or group name (the `@handle` the UI shows).
    pub name: String,
    /// Full name or group display name; empty when the row has none.
    pub display_name: String,
}

/// Query parameters for `GET /templates/{template_id}/permissions/principals`.
/// Every field is optional: omitted means the server default. `kind`
/// travels as a raw string so an unknown value reaches the caller as the
/// spec-17 validation envelope naming the field, not a deserializer blob.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema, utoipa::IntoParams))]
#[cfg_attr(feature = "utoipa", into_params(parameter_in = Query))]
pub struct ListTemplatePrincipals {
    /// `"user"` (default) or `"group"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Case-insensitive substring over username + full name (users) or
    /// name + display name (groups). Never matches email.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub q: Option<String>,
    /// Page size, `1..=TEMPLATE_PRINCIPALS_MAX_PAGE_SIZE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    /// Opaque keyset cursor from a previous `next_cursor`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
}

impl ListTemplatePrincipals {
    /// The first page of one principal kind, no search.
    #[must_use]
    pub fn for_kind(kind: TemplatePrincipalKind) -> Self {
        Self {
            kind: Some(kind.as_str().to_owned()),
            ..Self::default()
        }
    }

    /// Restrict the page to rows matching this search term.
    #[must_use]
    pub fn with_search(mut self, q: impl Into<String>) -> Self {
        self.q = Some(q.into());
        self
    }

    /// Request at most this many rows per page (server-capped).
    #[must_use]
    pub fn with_limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Continue the page after a previous `next_cursor`.
    #[must_use]
    pub fn with_cursor(mut self, after: impl Into<String>) -> Self {
        self.after = Some(after.into());
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Page;
    use serde_json::json;

    #[test]
    fn rows_carry_only_the_restricted_projection_fields() {
        let row = EligiblePrincipal {
            principal_type: TemplatePrincipalKind::User,
            principal_id: Id::parse_str("018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55").expect("id"),
            name: "alice".to_owned(),
            display_name: "Alice Chen".to_owned(),
        };
        let value = serde_json::to_value(&row).expect("serialize");
        // The projection is exactly these four keys: no email, no status,
        // no last-seen/role/organization/quota fields may ever appear.
        assert_eq!(
            value,
            json!({
                "principal_type": "user",
                "principal_id": "018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
                "name": "alice",
                "display_name": "Alice Chen",
            })
        );
        let keys: Vec<&String> = value.as_object().expect("object").keys().collect();
        for leaked in ["email", "last_seen_at", "roles", "organization_ids", "status"] {
            assert!(!keys.contains(&&leaked.to_owned()), "leaked {leaked}");
        }
        // Round-trips, so server and SDKs cannot drift on nullability.
        let parsed: EligiblePrincipal = serde_json::from_value(value).expect("round trip");
        assert_eq!(parsed, row);
    }

    #[test]
    fn kind_uses_the_grant_vocabulary_with_an_unknown_fallback() {
        assert_eq!(
            serde_json::to_value(TemplatePrincipalKind::Group).expect("v"),
            json!("group")
        );
        assert_eq!(TemplatePrincipalKind::User.as_str(), "user");
        let parsed: TemplatePrincipalKind =
            serde_json::from_str(r#""service_account""#).expect("fallback");
        assert_eq!(parsed, TemplatePrincipalKind::Unknown);
    }

    #[test]
    fn params_omit_unset_fields_and_keep_set_ones() {
        assert_eq!(
            serde_json::to_value(ListTemplatePrincipals::default()).expect("s"),
            json!({})
        );
        let query = ListTemplatePrincipals::for_kind(TemplatePrincipalKind::Group)
            .with_search("platform")
            .with_limit(10)
            .with_cursor("018f6d7f6a3c7f2e8a718f4d0e7b1a55");
        assert_eq!(
            serde_json::to_value(&query).expect("s"),
            json!({
                "kind": "group",
                "q": "platform",
                "limit": 10,
                "after": "018f6d7f6a3c7f2e8a718f4d0e7b1a55",
            })
        );
    }

    #[test]
    fn page_envelope_matches_the_shared_cursor_shape() {
        let page = Page::<EligiblePrincipal> {
            items: Vec::new(),
            next_cursor: None,
        };
        assert_eq!(
            serde_json::to_string(&page).expect("s"),
            r#"{"items":[],"next_cursor":null}"#
        );
    }
}
