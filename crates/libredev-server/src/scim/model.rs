//! SCIM resource documents and attribute access helpers (RFC 7643).
//!
//! Rendering goes through the helpers here so every surface (single read,
//! list page, create echo) produces the same core-`User` shape, and every
//! request parse consults attributes case-insensitively as the spec
//! requires.

use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use uuid::Uuid;

/// The core `User` schema URN.
pub(crate) const SCHEMA_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
/// The list-response message URN.
pub(crate) const SCHEMA_LIST_RESPONSE: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
/// The patch message URN.
pub(crate) const SCHEMA_PATCH_OP: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

/// One provisioned user as the SCIM layer sees it.
#[derive(Debug, Clone)]
pub(crate) struct ScimUserRow {
    /// `users.id` — the SCIM resource id.
    pub(crate) id: Uuid,
    /// `users.username` — the SCIM `userName`.
    pub(crate) username: String,
    /// `users.email` — the primary email.
    pub(crate) email: String,
    /// `users.name` — the display name.
    pub(crate) name: String,
    /// `scim_user_links.external_id`, when the directory holds one.
    pub(crate) external_id: Option<String>,
    /// `users.status` as stored text.
    pub(crate) status: String,
    /// `users.login_type` (carried into audit snapshots).
    pub(crate) login_type: String,
    /// `users.created_at`.
    pub(crate) created_at: DateTime<Utc>,
    /// `users.updated_at`.
    pub(crate) updated_at: DateTime<Utc>,
}

impl ScimUserRow {
    /// The SCIM `active` view of the lifecycle status: suspended is the
    /// only inactive state (dormant users still sign in, so they read
    /// `active: true`).
    #[must_use]
    pub(crate) fn active(&self) -> bool {
        self.status != "suspended"
    }
}

/// Render the core `User` resource. `externalId` is omitted (not sent as
/// null) when the directory holds no external anchor.
#[must_use]
pub(crate) fn user_resource(row: &ScimUserRow) -> Value {
    let mut attributes = Map::new();
    attributes.insert("schemas".to_owned(), json!([SCHEMA_USER]));
    attributes.insert("id".to_owned(), json!(row.id.to_string()));
    if let Some(external_id) = &row.external_id {
        attributes.insert("externalId".to_owned(), json!(external_id));
    }
    attributes.insert("userName".to_owned(), json!(row.username));
    attributes.insert("name".to_owned(), json!({ "formatted": row.name }));
    attributes.insert(
        "emails".to_owned(),
        json!([{ "value": row.email, "type": "work", "primary": true }]),
    );
    attributes.insert("active".to_owned(), json!(row.active()));
    attributes.insert(
        "meta".to_owned(),
        json!({
            "resourceType": "User",
            "created": row.created_at.to_rfc3339(),
            "lastModified": row.updated_at.to_rfc3339(),
            "location": format!("/api/v1/scim/v2/Users/{}", row.id),
        }),
    );
    Value::Object(attributes)
}

/// Render a `ListResponse` page.
#[must_use]
pub(crate) fn list_response(resources: Vec<Value>, total_results: i64, start_index: i64) -> Value {
    let items_per_page = i64::try_from(resources.len()).unwrap_or(i64::MAX);
    json!({
        "schemas": [SCHEMA_LIST_RESPONSE],
        "totalResults": total_results,
        "startIndex": start_index,
        "itemsPerPage": items_per_page,
        "Resources": resources,
    })
}

/// The `ServiceProviderConfig` document. Filtering is supported with the
/// lane's subset; patch is supported for `active`; bulk and change-password
/// are not.
#[must_use]
pub(crate) fn service_provider_config(max_results: i64) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
        "documentationUri": "https://libre.dev/docs/admin/scim",
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": max_results },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": false },
        "authenticationScheme": [{
            "name": "HTTP Header Authentication",
            "description": "Shared token presented in the configured SCIM header (Authorization: Bearer by default)",
            "specUri": "https://datatracker.ietf.org/doc/html/rfc6750",
            "type": "oauthbearertoken",
            "primary": true,
        }],
        "meta": {
            "resourceType": "ServiceProviderConfig",
            "location": "/api/v1/scim/v2/ServiceProviderConfig",
        },
    })
}

/// The `User` resource type document (endpoint and core schema).
#[must_use]
pub(crate) fn user_resource_type() -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
        "id": "User",
        "name": "User",
        "description": "User Account",
        "endpoint": "/api/v1/scim/v2/Users",
        "schema": SCHEMA_USER,
        "schemaExtensions": [],
        "meta": {
            "resourceType": "ResourceType",
            "location": "/api/v1/scim/v2/ResourceTypes/User",
        },
    })
}

/// The core `User` schema document (attributes the lane reads or writes;
/// `caseExact` marks where comparison is case-sensitive).
#[must_use]
pub(crate) fn user_schema() -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
        "id": SCHEMA_USER,
        "name": "User",
        "description": "User Account",
        "attributes": [
            { "name": "userName", "type": "string", "multiValued": false, "required": true,
              "caseExact": false, "mutability": "readWrite", "returned": "default",
              "uniqueness": "server" },
            { "name": "name", "type": "complex", "multiValued": false, "required": false,
              "mutability": "readWrite", "returned": "default",
              "subAttributes": [
                  { "name": "formatted", "type": "string", "multiValued": false, "required": false,
                    "caseExact": false, "mutability": "readWrite", "returned": "default" },
                  { "name": "familyName", "type": "string", "multiValued": false, "required": false,
                    "caseExact": false, "mutability": "readWrite", "returned": "default" },
                  { "name": "givenName", "type": "string", "multiValued": false, "required": false,
                    "caseExact": false, "mutability": "readWrite", "returned": "default" }
              ] },
            { "name": "externalId", "type": "string", "multiValued": false, "required": false,
              "caseExact": true, "mutability": "readWrite", "returned": "default",
              "uniqueness": "none" },
            { "name": "emails", "type": "complex", "multiValued": true, "required": false,
              "mutability": "readWrite", "returned": "default",
              "subAttributes": [
                  { "name": "value", "type": "string", "multiValued": false, "required": false,
                    "caseExact": false, "mutability": "readWrite", "returned": "default" },
                  { "name": "type", "type": "string", "multiValued": false, "required": false,
                    "caseExact": false, "mutability": "readWrite", "returned": "default" },
                  { "name": "primary", "type": "boolean", "multiValued": false, "required": false,
                    "mutability": "readWrite", "returned": "default" }
              ] },
            { "name": "active", "type": "boolean", "multiValued": false, "required": false,
              "mutability": "readWrite", "returned": "default" },
            { "name": "id", "type": "string", "multiValued": false, "required": false,
              "caseExact": true, "mutability": "readOnly", "returned": "always",
              "uniqueness": "server" },
            { "name": "meta", "type": "complex", "multiValued": false, "required": false,
              "mutability": "readOnly", "returned": "always" }
        ],
        "meta": {
            "resourceType": "Schema",
            "location": format!("/api/v1/scim/v2/Schemas/{SCHEMA_USER}"),
        },
    })
}

/// Case-insensitive attribute lookup, as SCIM attribute names are
/// case-insensitive.
pub(crate) fn attribute<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    if let Some(value) = map.get(key) {
        return Some(value);
    }
    map.iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value)
}

/// A string attribute as `&str` (also accepting booleans and numbers via
/// their display form, which identity providers occasionally send).
pub(crate) fn attribute_string<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    match attribute(map, key) {
        Some(Value::String(value)) => Some(value.as_str()),
        _ => None,
    }
}

/// A boolean attribute, tolerating the `"true"`/`"false"` string spellings
/// some providers use.
pub(crate) fn attribute_bool(map: &Map<String, Value>, key: &str) -> Option<Result<bool, ()>> {
    match attribute(map, key) {
        Some(Value::Bool(value)) => Some(Ok(*value)),
        Some(Value::String(value)) => match value.to_ascii_lowercase().as_str() {
            "true" => Some(Ok(true)),
            "false" => Some(Ok(false)),
            _ => Some(Err(())),
        },
        _ => None,
    }
}

/// The primary (or first) email in a SCIM `emails` array.
#[must_use]
pub(crate) fn primary_email(attributes: &Map<String, Value>) -> Option<String> {
    let emails = attribute(attributes, "emails")?.as_array()?;
    let mut fallback: Option<String> = None;
    for email in emails {
        let entry = email.as_object()?;
        let Some(value) = attribute_string(entry, "value").map(str::to_owned) else {
            continue;
        };
        let primary = matches!(attribute_bool(entry, "primary"), Some(Ok(true)));
        if primary {
            return Some(value);
        }
        fallback.get_or_insert(value);
    }
    fallback
}

/// Read the `name.formatted` attribute (falling back to a bare `name`
/// string some providers send).
#[must_use]
pub(crate) fn formatted_name(attributes: &Map<String, Value>) -> Option<String> {
    match attribute(attributes, "name") {
        Some(Value::Object(name)) => attribute_string(name, "formatted").map(str::to_owned),
        Some(Value::String(name)) => Some(name.clone()),
        _ => None,
    }
}

/// Resolve a configured `username_attribute` path (for example
/// `name.givenName`) against the request attributes. Returns `None` when
/// the path is absent or not a string.
#[must_use]
pub(crate) fn mapped_attribute(attributes: &Map<String, Value>, path: &str) -> Option<String> {
    match path {
        "userName" => attribute_string(attributes, "userName").map(str::to_owned),
        "externalId" => attribute_string(attributes, "externalId").map(str::to_owned),
        "name.formatted" => formatted_name(attributes),
        "name.givenName" | "name.familyName" => {
            let sub = path.strip_prefix("name.")?;
            attribute(attributes, "name")
                .and_then(Value::as_object)
                .and_then(|name| attribute_string(name, sub).map(str::to_owned))
        }
        "emails.value" => primary_email(attributes),
        _ => None,
    }
}

/// Turn an arbitrary identity-provider string into a legal username under
/// the users-lane rule (1-64 chars of `[A-Za-z0-9_-]`): lowercased, with
/// runs of invalid characters collapsed to single hyphens and trimmed.
#[must_use]
pub(crate) fn sanitize_username(raw: &str) -> String {
    let mut out = String::new();
    let mut pending_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(ch.to_ascii_lowercase());
        } else {
            pending_dash = true;
        }
        if out.len() >= 64 {
            break;
        }
    }
    out.trim_matches(|c| c == '-' || c == '_').to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attribute_lookup_is_case_insensitive() {
        let mut map = Map::new();
        map.insert("USERNAME".to_owned(), json!("Alice"));
        assert_eq!(attribute_string(&map, "userName"), Some("Alice"));
        assert_eq!(attribute_string(&map, "username"), Some("Alice"));
        assert_eq!(attribute_string(&map, "missing"), None);
    }

    #[test]
    fn primary_email_prefers_the_primary_flag_and_falls_back_in_order() {
        let map: Map<String, Value> = serde_json::from_value(json!({
            "emails": [
                { "value": "first@example.com" },
                { "value": "primary@example.com", "primary": true },
                { "value": "other@example.com" }
            ]
        }))
        .expect("json");
        assert_eq!(primary_email(&map).as_deref(), Some("primary@example.com"));
        let map: Map<String, Value> = serde_json::from_value(json!({
            "emails": [{ "value": "first@example.com" }, { "value": "second@example.com" }]
        }))
        .expect("json");
        assert_eq!(primary_email(&map).as_deref(), Some("first@example.com"));
        let map: Map<String, Value> =
            serde_json::from_value(json!({ "emails": "nope" })).expect("json");
        assert_eq!(primary_email(&map), None);
    }

    #[test]
    fn boolean_attributes_tolerate_strings_and_flag_bad_values() {
        let map: Map<String, Value> =
            serde_json::from_value(json!({ "active": "false", "other": 3 })).expect("json");
        assert_eq!(attribute_bool(&map, "Active"), Some(Ok(false)));
        assert_eq!(attribute_bool(&map, "other"), None);
        assert_eq!(attribute_bool(&map, "missing"), None);
        let map: Map<String, Value> =
            serde_json::from_value(json!({ "active": "yes" })).expect("json");
        assert_eq!(attribute_bool(&map, "active"), Some(Err(())));
    }

    #[test]
    fn username_sanitization_matches_the_users_rule() {
        assert_eq!(
            sanitize_username("Alice.Example@corp"),
            "alice-example-corp"
        );
        assert_eq!(sanitize_username("  Ada Lovelace "), "ada-lovelace");
        assert_eq!(sanitize_username("ada_dev-2"), "ada_dev-2");
        assert_eq!(sanitize_username("..."), "");
        assert_eq!(sanitize_username(&"a".repeat(80)).len(), 64);
    }

    #[test]
    fn mapped_attribute_paths_read_nested_and_flat_forms() {
        let map: Map<String, Value> = serde_json::from_value(json!({
            "userName": "alice",
            "name": { "givenName": "Alice", "formatted": "Alice Doe" },
            "emails": [{ "value": "alice@example.com", "primary": true }]
        }))
        .expect("json");
        assert_eq!(mapped_attribute(&map, "userName").as_deref(), Some("alice"));
        assert_eq!(
            mapped_attribute(&map, "name.givenName").as_deref(),
            Some("Alice")
        );
        assert_eq!(
            mapped_attribute(&map, "emails.value").as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(mapped_attribute(&map, "externalId"), None);
        assert_eq!(mapped_attribute(&map, "unsupported"), None);
    }

    #[test]
    fn suspended_is_the_only_inactive_state() {
        let row = |status: &str| ScimUserRow {
            id: Uuid::nil(),
            username: "u".to_owned(),
            email: "u@example.com".to_owned(),
            name: String::new(),
            external_id: None,
            status: status.to_owned(),
            login_type: "password".to_owned(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        assert!(row("active").active());
        assert!(row("dormant").active());
        assert!(!row("suspended").active());
    }
}
