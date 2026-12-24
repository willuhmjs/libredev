//! Daemon authentication and handshake metadata (spec 06 "Auth handshake").
//!
//! Every RPC carries `authorization: Bearer ldv_pr_<id12>_<secret43>` plus
//! daemon-declared identity headers. The token resolves to one of three
//! flavors; identity trust depends on the flavor:
//!
//! - `PreShared`: deployment-wide secret; declared org/name/tags trusted.
//! - `Scoped`: bound to a fixed (org, key, tags) binding; declarations must
//!   be consistent and the token wins.
//! - `Session`: user session token; tags are mutated to
//!   `scope=user, owner=<user_id>`.

use async_trait::async_trait;
use tonic::Status;
use tonic::metadata::MetadataMap;

use crate::tags::{
    OWNER_TAG, SCOPE_TAG, SCOPE_USER, Tags, key_tags_satisfied, normalize_session_tags,
    normalize_tags, parse_tags, validate_scope,
};

/// Sole provisioner-daemon token prefix (decision F2; `oat_` retired).
pub const TOKEN_PREFIX: &str = "ldv_pr_";
/// Supported protocol major (`x-libredev-proto-major`).
pub const SUPPORTED_PROTO_MAJOR: i64 = 1;
/// Current protocol minor; additive changes bump this.
pub const PROTO_MINOR: i64 = 0;

const MD_AUTHORIZATION: &str = "authorization";
const MD_DAEMON_NAME: &str = "x-libredev-daemon-name";
const MD_ORGANIZATION: &str = "x-libredev-organization";
const MD_PROVISIONERS: &str = "x-libredev-provisioners";
const MD_TAGS: &str = "x-libredev-tags";
const MD_PROTO_MAJOR: &str = "x-libredev-proto-major";
const MD_PROTO_MINOR: &str = "x-libredev-proto-minor";
const MD_BUILD_VERSION: &str = "x-libredev-build-version";
const SESSION_TOKEN_PREFIX: &str = "ldv_at_";

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("missing authorization metadata")]
    MissingAuthorization,
    #[error("authorization header must be `Bearer <token>`")]
    NotBearer,
    #[error("token must use the ldv_pr_ prefix")]
    WrongPrefix,
    #[error("token must have the form ldv_<type>_<id12>_<secret43>")]
    Malformed,
}

/// Parsed bearer credential: `id` selects the token row, `secret` proves it.
#[derive(Clone, PartialEq, Eq)]
pub struct RawToken {
    pub id: String,
    pub secret: String,
}

impl std::fmt::Debug for RawToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawToken")
            .field("id", &self.id)
            .field("secret", &"[redacted]")
            .finish()
    }
}

impl RawToken {
    /// Parse a provisioner bearer value per the token contract.
    pub fn parse_bearer(header: &str) -> Result<Self, AuthError> {
        Self::parse(Self::bearer(header)?)
    }

    fn bearer(header: &str) -> Result<&str, AuthError> {
        header
            .strip_prefix("Bearer ")
            .or_else(|| header.strip_prefix("bearer "))
            .ok_or(AuthError::NotBearer)
    }

    pub fn parse(token: &str) -> Result<Self, AuthError> {
        Self::parse_prefixed(token, TOKEN_PREFIX)
    }

    pub(crate) fn parse_session(token: &str) -> Result<Self, AuthError> {
        Self::parse_prefixed(token, SESSION_TOKEN_PREFIX)
    }

    fn parse_prefixed(token: &str, prefix: &str) -> Result<Self, AuthError> {
        let rest = token.strip_prefix(prefix).ok_or(AuthError::WrongPrefix)?;
        let (id, secret) = rest.split_once('_').ok_or(AuthError::Malformed)?;
        // Mirrors the server's authn::tokens::parse: base62 id12 plus the
        // 43-char base64url secret the server mints (43 base64url chars
        // always decode to 32 bytes, so charset plus length is the server's
        // exact strictness).
        if id.len() != 12
            || secret.len() != 43
            || !id.bytes().all(|b| b.is_ascii_alphanumeric())
            || !secret
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(AuthError::Malformed);
        }
        Ok(Self {
            id: id.to_string(),
            secret: secret.to_string(),
        })
    }

    fn parse_any_bearer(header: &str) -> Result<(Self, bool), AuthError> {
        let token = Self::bearer(header)?;
        if let Ok(parsed) = Self::parse(token) {
            return Ok((parsed, false));
        }
        Self::parse_session(token)
            .map(|parsed| (parsed, true))
            .map_err(|_| Self::parse(token).expect_err("provisioner parse failed"))
    }

    /// Token display for logs: first 5 chars of the id only (spec 17 2.5).
    #[must_use]
    pub fn redacted(&self) -> String {
        format!("{TOKEN_PREFIX}{}", &self.id[..self.id.len().min(5)])
    }
}

/// What a presented `ldv_pr_` credential resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenFlavor {
    /// Deployment-wide secret; declares its own org/name/tags.
    PreShared,
    /// Organization-scoped provisioner key with fixed bindings.
    Scoped {
        organization_id: String,
        key_id: String,
        name: Option<String>,
        fixed_tags: Tags,
    },
    /// User session token (ephemeral CLI daemon).
    Session { user_id: String },
}

/// Resolves presented tokens to flavors. The database-backed
/// implementation (hashed `ldv_pr_` rows) lands with the server wiring;
/// the protocol surface only needs this port.
#[async_trait]
pub trait AuthProvider: Send + Sync + 'static {
    async fn resolve(&self, token: &RawToken) -> Option<TokenFlavor>;
}

/// Test/embedded resolver over a static map.
#[derive(Debug, Clone, Default)]
pub struct StaticAuth(pub Vec<(RawToken, TokenFlavor)>);

#[async_trait]
impl AuthProvider for StaticAuth {
    async fn resolve(&self, token: &RawToken) -> Option<TokenFlavor> {
        self.0
            .iter()
            .find(|(t, _)| t == token)
            .map(|(_, f)| f.clone())
    }
}

/// Daemon-declared handshake from gRPC metadata.
#[derive(Debug, Clone, Default)]
pub struct Handshake {
    pub name: String,
    pub organization: Option<String>,
    pub provisioners: Vec<String>,
    pub tags: Tags,
    pub proto_major: i64,
    pub proto_minor: i64,
    pub build_version: String,
}

impl Handshake {
    fn from_metadata(md: &MetadataMap) -> Result<Self, Status> {
        let get = |key: &'static str| -> Result<Option<String>, Status> {
            md.get(key)
                .map(|v| {
                    v.to_str()
                        .map(str::to_string)
                        .map_err(|_| Status::invalid_argument(format!("{key} must be ascii")))
                })
                .transpose()
        };
        let name = get(MD_DAEMON_NAME)?.unwrap_or_default();
        if name.is_empty() {
            return Err(Status::invalid_argument("missing x-libredev-daemon-name"));
        }
        let provisioners: Vec<String> = get(MD_PROVISIONERS)?
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect();
        if provisioners.is_empty() {
            return Err(Status::invalid_argument("missing x-libredev-provisioners"));
        }
        let tags = match get(MD_TAGS)? {
            Some(raw) => parse_tags(&raw).map_err(Status::invalid_argument)?,
            None => Tags::new(),
        };
        validate_scope(&tags).map_err(|error| Status::invalid_argument(error.to_string()))?;
        let Some(major) = get(MD_PROTO_MAJOR)? else {
            return Err(Status::failed_precondition(
                "missing x-libredev-proto-major",
            ));
        };
        let proto_major = major
            .parse()
            .map_err(|_| Status::invalid_argument("x-libredev-proto-major is not numeric"))?;
        let proto_minor = get(MD_PROTO_MINOR)?.unwrap_or_default();
        let proto_minor =
            proto_minor
                .parse()
                .unwrap_or(if proto_minor.is_empty() { 0 } else { -1 });
        if proto_minor < 0 {
            return Err(Status::invalid_argument(
                "x-libredev-proto-minor is not numeric",
            ));
        }
        Ok(Self {
            name,
            organization: get(MD_ORGANIZATION)?,
            provisioners,
            tags,
            proto_major,
            proto_minor,
            build_version: get(MD_BUILD_VERSION)?.unwrap_or_default(),
        })
    }
}

/// Fully resolved per-connection daemon identity.
#[derive(Debug, Clone)]
pub struct Identity {
    pub organization_id: String,
    pub key_id: String,
    pub name: String,
    pub provisioners: Vec<String>,
    pub tags: Tags,
    pub proto_major: i64,
    pub proto_minor: i64,
    pub build_version: String,
    pub flavor: TokenFlavor,
}

fn reject_version(h: &Handshake) -> Result<(), Status> {
    if h.proto_major != SUPPORTED_PROTO_MAJOR {
        return Err(Status::failed_precondition(format!(
            "unsupported provisioner protocol major {} (server supports {SUPPORTED_PROTO_MAJOR}.{}); \
             ensure your provisioner daemon is up-to-date",
            h.proto_major, PROTO_MINOR
        )));
    }
    Ok(())
}

/// PSK and scoped-key credentials are organization-scoped by construction:
/// their enforced identity is `scope=organization, owner=""` — ownership is
/// a property of the credential, never of the declaration (only session
/// credentials carry a user identity). Normalization would silently rewrite
/// a contradicting declaration; reject it instead, so a caller can never
/// (even briefly) register a daemon under borrowed ownership, the daemon's
/// own logs name the conflict, and a spoof attempt surfaces as a refused
/// connection rather than a quietly narrowed tag set. An empty declared
/// `owner=` matches the enforced value and stays acceptable.
fn enforce_org_scoped_identity(tags: &Tags) -> Result<(), Status> {
    if tags.get(OWNER_TAG).is_some_and(|owner| !owner.is_empty()) {
        return Err(Status::permission_denied(
            "the owner tag is enforced from the credential; a non-empty \
             declared owner is only valid for session daemons",
        ));
    }
    if tags.get(SCOPE_TAG).is_some_and(|scope| scope == SCOPE_USER) {
        return Err(Status::permission_denied(
            "the user scope is enforced from session credentials; preshared \
             and provisioner-key daemons are organization-scoped",
        ));
    }
    Ok(())
}

/// Extract auth + handshake metadata and resolve the connection identity.
/// `default_organization` selects the org for PSK tokens that omit it.
pub async fn resolve_identity(
    md: &MetadataMap,
    auth: &impl AuthProvider,
    default_organization: Option<&str>,
) -> Result<Identity, Status> {
    let header = md
        .get(MD_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| Status::unauthenticated(AuthError::MissingAuthorization.to_string()))?;
    let (token, session_token) =
        RawToken::parse_any_bearer(header).map_err(|e| Status::unauthenticated(e.to_string()))?;
    let flavor = auth
        .resolve(&token)
        .await
        .ok_or_else(|| Status::permission_denied("unknown or revoked provisioner token"))?;
    if session_token != matches!(flavor, TokenFlavor::Session { .. }) {
        return Err(Status::permission_denied(
            "token type does not match its authenticated identity",
        ));
    }
    let h = Handshake::from_metadata(md)?;
    reject_version(&h)?;

    let (organization_id, key_id, name, tags) = match &flavor {
        TokenFlavor::PreShared => {
            let org = h
                .organization
                .as_deref()
                .or(default_organization)
                .ok_or_else(|| {
                    // FailedPrecondition, not InvalidArgument: the daemon's
                    // `is_fatal` classifier exits on it instead of retrying a
                    // permanent configuration gap forever (spec 06 "Auth
                    // handshake").
                    Status::failed_precondition(
                        "PSK daemons must declare x-libredev-organization \
                     (provisioner daemon --organization or LIBREDEV_ORGANIZATION)",
                    )
                })?;
            enforce_org_scoped_identity(&h.tags)?;
            let tags = normalize_tags(&h.tags, None)
                .map_err(|error| Status::permission_denied(error.to_string()))?;
            (
                org.to_string(),
                format!("psk:{}", token.id),
                h.name.clone(),
                tags,
            )
        }
        TokenFlavor::Scoped {
            organization_id,
            key_id,
            name: key_name,
            fixed_tags,
        } => {
            if h.organization
                .as_deref()
                .is_some_and(|org| org != organization_id)
            {
                return Err(Status::permission_denied(
                    "declared organization does not match the provisioner key",
                ));
            }
            enforce_org_scoped_identity(&h.tags)?;
            let fixed_tags = normalize_tags(fixed_tags, None)
                .map_err(|error| Status::permission_denied(error.to_string()))?;
            let declared_tags = normalize_tags(&h.tags, None)
                .map_err(|error| Status::permission_denied(error.to_string()))?;
            if !key_tags_satisfied(&fixed_tags, &declared_tags) {
                return Err(Status::permission_denied(
                    "declared tags do not contain the provisioner key's fixed tags",
                ));
            }
            if let Some(kn) = key_name
                && *kn != h.name
            {
                return Err(Status::permission_denied(
                    "declared daemon name does not match the provisioner key",
                ));
            }
            (
                organization_id.clone(),
                key_id.clone(),
                h.name.clone(),
                declared_tags,
            )
        }
        TokenFlavor::Session { user_id } => {
            let tags = normalize_session_tags(&h.tags, user_id)
                .map_err(|error| Status::permission_denied(error.to_string()))?;
            let organization = default_organization.ok_or_else(|| {
                Status::invalid_argument("session daemons require an organization")
            })?;
            (
                organization.to_string(),
                format!("session:{user_id}"),
                h.name.clone(),
                tags,
            )
        }
    };

    Ok(Identity {
        organization_id,
        key_id,
        name,
        provisioners: h.provisioners.clone(),
        tags,
        proto_major: h.proto_major,
        proto_minor: h.proto_minor,
        build_version: h.build_version.clone(),
        flavor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_goldens() {
        let ok = "ldv_pr_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";
        let t = RawToken::parse_bearer(&format!("Bearer {ok}")).expect("valid");
        assert_eq!(t.id, "0196e2c0abcd");
        assert_eq!(
            t.secret.len(),
            43,
            "base64url wire length of 32 secret bytes"
        );
        assert_eq!(
            RawToken::parse_bearer(ok).unwrap_err().to_string(),
            AuthError::NotBearer.to_string()
        );
        assert!(matches!(
            RawToken::parse_bearer(
                "Bearer oat_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s"
            ),
            Err(AuthError::WrongPrefix)
        ));
        assert!(matches!(
            RawToken::parse_bearer(
                "Bearer ldv_pr_short_too_short_0123456789abcdef0123456789abcdef"
            ),
            Err(AuthError::Malformed)
        ));
        assert_eq!(t.redacted(), "ldv_pr_0196e");
    }

    fn md(pairs: &[(&'static str, &str)]) -> MetadataMap {
        let mut m = MetadataMap::new();
        for (k, v) in pairs {
            m.insert(*k, v.parse().expect("ascii metadata"));
        }
        m
    }

    fn full_handshake(extra: &[(&'static str, &str)]) -> MetadataMap {
        let mut pairs = vec![
            (
                "authorization",
                "Bearer ldv_pr_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s",
            ),
            ("x-libredev-daemon-name", "daemond"),
            ("x-libredev-provisioners", "terraform,echo"),
            ("x-libredev-proto-major", "1"),
            ("x-libredev-proto-minor", "0"),
            ("x-libredev-build-version", "v0.1.0"),
        ];
        pairs.extend_from_slice(extra);
        md(&pairs)
    }

    #[tokio::test]
    async fn psk_trusts_declaration_and_defaults_scope() {
        let auth = StaticAuth(vec![(
            RawToken {
                id: "0196e2c0abcd".into(),
                secret: "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s".into(),
            },
            TokenFlavor::PreShared,
        )]);
        let m = full_handshake(&[("x-libredev-tags", "region=eu")]);
        let id = resolve_identity(&m, &auth, Some("org-1"))
            .await
            .expect("id");
        assert_eq!(id.organization_id, "org-1");
        assert_eq!(id.tags["scope"], "organization");
        assert_eq!(id.tags["owner"], "");
        assert_eq!(id.tags["region"], "eu");
        assert_eq!(id.provisioners, vec!["terraform", "echo"]);

        for raw in [
            "scope=user",
            "scope=invalid",
            // Owner identity is enforced from the credential: a PSK daemon
            // declaring any owner — malformed, non-UUID, or a real (other)
            // user's UUID — is refused, never silently rewritten.
            "owner=not-a-uuid",
            "owner=018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "scope=user,owner=018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
        ] {
            let rejected = full_handshake(&[("x-libredev-tags", raw)]);
            assert!(
                resolve_identity(&rejected, &auth, Some("org-1"))
                    .await
                    .is_err(),
                "PSK must not accept {raw}"
            );
        }

        // The enforced owner value itself remains declarable: `owner=` is
        // exactly what organization daemons normalize to.
        let empty_owner = full_handshake(&[("x-libredev-tags", "region=eu,owner=")]);
        let id = resolve_identity(&empty_owner, &auth, Some("org-1"))
            .await
            .expect("empty owner matches the enforced identity");
        assert_eq!(id.tags["owner"], "");
    }

    #[tokio::test]
    async fn scoped_key_enforces_bindings() {
        let mut fixed = Tags::new();
        fixed.insert("env".into(), "prod".into());
        let auth = StaticAuth(vec![(
            RawToken {
                id: "0196e2c0abcd".into(),
                secret: "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s".into(),
            },
            TokenFlavor::Scoped {
                organization_id: "org-key".into(),
                key_id: "key-1".into(),
                name: None,
                fixed_tags: fixed,
            },
        )]);
        let bad = full_handshake(&[("x-libredev-tags", "env=dev")]);
        let err = resolve_identity(&bad, &auth, None).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        let good = full_handshake(&[("x-libredev-tags", "env=prod,extra=1")]);
        let id = resolve_identity(&good, &auth, None).await.expect("id");
        assert_eq!(id.organization_id, "org-key");
        assert_eq!(id.key_id, "key-1");
        let wrong_org = full_handshake(&[
            ("x-libredev-organization", "org-other"),
            ("x-libredev-tags", "env=prod"),
        ]);
        let err = resolve_identity(&wrong_org, &auth, None).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        // Owner spoofing over a scoped key — malformed, non-UUID, a real
        // other user's UUID, or an explicit user scope — never registers.
        for raw in [
            "env=prod,owner=not-a-uuid",
            "env=prod,owner=018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
            "env=prod,scope=user,owner=018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
        ] {
            let spoof = full_handshake(&[("x-libredev-tags", raw)]);
            let err = resolve_identity(&spoof, &auth, None)
                .await
                .expect_err(&format!("{raw} must be denied"));
            assert_eq!(err.code(), tonic::Code::PermissionDenied, "{raw}");
        }

        // The empty (enforced) owner stays acceptable alongside the
        // satisfying fixed tags.
        let empty_owner = full_handshake(&[("x-libredev-tags", "env=prod,owner=")]);
        let id = resolve_identity(&empty_owner, &auth, None)
            .await
            .expect("organization owner='' is the enforced identity");
        assert_eq!(id.tags["owner"], "");
        assert_eq!(id.tags["env"], "prod");
    }

    #[tokio::test]
    async fn session_token_pins_user_scope() {
        let user_id = uuid::Uuid::now_v7().to_string();
        let auth = StaticAuth(vec![(
            RawToken {
                id: "0196e2c0abcd".into(),
                secret: "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s".into(),
            },
            TokenFlavor::Session {
                user_id: user_id.clone(),
            },
        )]);
        let mut m = full_handshake(&[("x-libredev-tags", "scope=organization,owner=other")]);
        m.insert(
            "authorization",
            "Bearer ldv_at_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s"
                .parse()
                .expect("session token"),
        );
        let id = resolve_identity(&m, &auth, Some("org-1"))
            .await
            .expect("id");
        assert_eq!(id.tags["scope"], "user");
        assert_eq!(id.tags["owner"], user_id);

        // A session daemon may not borrow another user's identity either:
        // even a well-formed cross-user UUID in the declaration is replaced
        // by the authenticated user the token resolved to.
        let mut borrowed = full_handshake(&[(
            "x-libredev-tags",
            "scope=user,owner=018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55",
        )]);
        borrowed.insert(
            "authorization",
            "Bearer ldv_at_0196e2c0abcd_q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s"
                .parse()
                .expect("session token"),
        );
        let id = resolve_identity(&borrowed, &auth, Some("org-1"))
            .await
            .expect("session identity is the token's user");
        assert_eq!(id.tags["scope"], "user");
        assert_eq!(id.tags["owner"], user_id);
    }

    #[tokio::test]
    async fn unsupported_major_is_failed_precondition() {
        let auth = StaticAuth(vec![(
            RawToken {
                id: "0196e2c0abcd".into(),
                secret: "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s".into(),
            },
            TokenFlavor::PreShared,
        )]);
        let m = full_handshake(&[("x-libredev-proto-major", "2")]);
        let err = resolve_identity(&m, &auth, Some("org-1"))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
    }

    #[tokio::test]
    async fn psk_without_declared_organization_is_non_retryable() {
        let auth = StaticAuth(vec![(
            RawToken {
                id: "0196e2c0abcd".into(),
                secret: "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s".into(),
            },
            TokenFlavor::PreShared,
        )]);
        let m = full_handshake(&[]);
        let err = resolve_identity(&m, &auth, None).await.unwrap_err();
        // Must be a code the daemon client treats as fatal, so a missing
        // organization declaration exits instead of looping forever.
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        assert!(err.message().contains("x-libredev-organization"));
    }

    #[tokio::test]
    async fn unknown_token_is_permission_denied() {
        let auth = StaticAuth::default();
        let m = full_handshake(&[]);
        let err = resolve_identity(&m, &auth, Some("org-1"))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }
}
