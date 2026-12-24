//! Typed reader for the template-ACL eligible-principal picker.
//!
//! Wraps the server's `GET /templates/{template_id}/permissions/principals`
//! (`crates/libredev-server/src/templates/sharing.rs`): a bounded,
//! authorization-scoped enumeration of the principals a caller may hand
//! template grants to. The response rows are the restricted projection
//! from `libredev-types::template_principals` — id, handle, display name —
//! and every row satisfies the mutation-eligibility rule (active non-system
//! member of the template's organization; live group of that organization),
//! so a row picked here passes the PUT validator.
//!
//! This is deliberately NOT the general user directory: it needs no site-
//! wide user read authority, and a credential without the `template:manage`
//! token scope or template `update` authority on the row is refused (403
//! for a readable template, 404 for an invisible one — existence never
//! leaks). Callers with only `read` authority on the template cannot
//! harvest the organization directory through this surface.

use crate::types::Page;
use crate::types::template_principals::{
    EligiblePrincipal, ListTemplatePrincipals, TemplatePrincipalKind,
};
use crate::{Client, Result};

pub use crate::types::template_principals::{
    TEMPLATE_PRINCIPALS_DEFAULT_PAGE_SIZE, TEMPLATE_PRINCIPALS_MAX_PAGE_SIZE,
    TEMPLATE_PRINCIPALS_MAX_SEARCH_LEN,
};

/// The picker page envelope: `{ items, next_cursor }`. Feed
/// `next_cursor` back through [`ListTemplatePrincipals::with_cursor`] to
/// continue; `None` ends the enumeration.
pub type TemplatePrincipalsPage = Page<EligiblePrincipal>;

impl Client {
    /// `GET /templates/{template_id}/permissions/principals`.
    ///
    /// The server gates the call on template `update` authority (plus the
    /// `template:manage` token scope) and constrains rows to the
    /// template's organization; `ListTemplatePrincipals::default()` asks
    /// for the first page of users with no search. A denied call decodes
    /// into [`Error::Api`](crate::Error::Api) with `FORBIDDEN` (readable
    /// template, missing update authority or scope) or `NOT_FOUND`
    /// (invisible template), mirroring the permission routes'
    /// 403-vs-404 rule.
    pub async fn list_template_eligible_principals(
        &self,
        template_id: crate::types::Id,
        query: &ListTemplatePrincipals,
    ) -> Result<TemplatePrincipalsPage> {
        self.get(
            format!("/templates/{template_id}/permissions/principals"),
            Some(query),
        )
        .await
    }

    /// Convenience: the first page of active in-organization members
    /// matching `q` (users search username + full name, never email).
    pub async fn search_template_eligible_users(
        &self,
        template_id: crate::types::Id,
        q: &str,
    ) -> Result<TemplatePrincipalsPage> {
        self.list_template_eligible_principals(
            template_id,
            &ListTemplatePrincipals::for_kind(TemplatePrincipalKind::User).with_search(q),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;
    use serde_json::{Value, json};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const TEMPLATE: &str = "018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6";
    const ROUTE: &str = "/api/v1/templates/018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f6/permissions/principals";

    fn client(server: &MockServer) -> Client {
        Client::new(server.uri(), "test-token")
    }

    fn page_body() -> Value {
        json!({
            "items": [
                {
                    "principal_type": "user",
                    "principal_id": "018f0000-0000-7000-8000-000000000001",
                    "name": "alice",
                    "display_name": "Alice Chen",
                },
                {
                    "principal_type": "group",
                    "principal_id": "018f0000-0000-7000-8000-000000000002",
                    "name": "platform",
                    "display_name": "Platform",
                },
            ],
            "next_cursor": "018f0000000070008000000000000002",
        })
    }

    #[tokio::test]
    async fn page_decodes_and_only_set_parameters_reach_the_wire() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(ROUTE))
            .respond_with(move |request: &wiremock::Request| {
                let pairs: Vec<(String, String)> = request.url.query_pairs().collect();
                // The client encodes through a JSON object, so pairs land
                // sorted; everything set must arrive, nothing unset may.
                assert_eq!(
                    pairs,
                    vec![
                        ("after".to_owned(), "018f0000000070008000000000000001".to_owned()),
                        ("kind".to_owned(), "group".to_owned()),
                        ("limit".to_owned(), "10".to_owned()),
                        ("q".to_owned(), "plat form".to_owned()),
                    ],
                    "exact query string"
                );
                ResponseTemplate::new(200).set_body_json(page_body())
            })
            .mount(&server)
            .await;
        let page = client(&server)
            .list_template_eligible_principals(
                crate::types::Id::parse_str(TEMPLATE).expect("template id"),
                &ListTemplatePrincipals::for_kind(TemplatePrincipalKind::Group)
                    .with_search("plat form")
                    .with_limit(10)
                    .with_cursor("018f0000000070008000000000000001"),
            )
            .await
            .expect("page");
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].principal_type, TemplatePrincipalKind::User);
        assert_eq!(page.items[0].name, "alice");
        assert_eq!(page.items[1].principal_type, TemplatePrincipalKind::Group);
        assert_eq!(
            page.next_cursor.as_deref(),
            Some("018f0000000070008000000000000002")
        );
    }

    #[tokio::test]
    async fn default_query_sends_no_parameters() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(ROUTE))
            .respond_with(move |request: &wiremock::Request| {
                assert!(
                    request.url.query().unwrap_or_default().is_empty(),
                    "defaults stay off the wire: {:?}",
                    request.url.query()
                );
                ResponseTemplate::new(200).set_body_json(json!({"items": [], "next_cursor": null}))
            })
            .mount(&server)
            .await;
        let page = client(&server)
            .list_template_eligible_principals(
                crate::types::Id::parse_str(TEMPLATE).expect("template id"),
                &ListTemplatePrincipals::default(),
            )
            .await
            .expect("empty page");
        assert!(page.items.is_empty());
        assert_eq!(page.next_cursor, None);
    }

    #[tokio::test]
    async fn user_search_helper_pins_the_user_kind() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(ROUTE))
            .respond_with(move |request: &wiremock::Request| {
                let pairs: Vec<(String, String)> = request.url.query_pairs().collect();
                assert_eq!(
                    pairs,
                    vec![("kind".to_owned(), "user".to_owned()), ("q".to_owned(), "alice".to_owned())]
                );
                ResponseTemplate::new(200).set_body_json(page_body())
            })
            .mount(&server)
            .await;
        client(&server)
            .search_template_eligible_users(
                crate::types::Id::parse_str(TEMPLATE).expect("template id"),
                "alice",
            )
            .await
            .expect("user search page");
    }

    #[tokio::test]
    async fn authority_denials_decode_as_api_errors() {
        let server = MockServer::start().await;
        // Readable template, missing update authority: 403 envelope.
        Mock::given(method("GET"))
            .and(path("/api/v1/templates/018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7/permissions/principals"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "message": "You do not have permission to update this template.",
                "validations": [],
                "code": "FORBIDDEN",
                "request_id": "r-1",
            })))
            .mount(&server)
            .await;
        // Invisible template: 404 envelope, never a disclosure 403.
        Mock::given(method("GET"))
            .and(path(ROUTE))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "message": "Resource not found or you do not have access to this resource",
                "validations": [],
                "code": "NOT_FOUND",
                "request_id": "r-2",
            })))
            .mount(&server)
            .await;
        let forbidden = client(&server)
            .list_template_eligible_principals(
                crate::types::Id::parse_str("018f7d3e-6f1a-7b2c-9c3d-a1b2c3d4e5f7").expect("id"),
                &ListTemplatePrincipals::default(),
            )
            .await
            .expect_err("403 decodes");
        match forbidden {
            Error::Api { status, error } => {
                assert_eq!(status, 403);
                assert_eq!(error.code, crate::ErrorCode::Forbidden);
            }
            other => panic!("expected api error, got {other:?}"),
        }
        let missing = client(&server)
            .list_template_eligible_principals(
                crate::types::Id::parse_str(TEMPLATE).expect("id"),
                &ListTemplatePrincipals::default(),
            )
            .await
            .expect_err("404 decodes");
        match missing {
            Error::Api { status, error } => {
                assert_eq!(status, 404);
                assert_eq!(error.code, crate::ErrorCode::NotFound);
            }
            other => panic!("expected api error, got {other:?}"),
        }
    }
}
