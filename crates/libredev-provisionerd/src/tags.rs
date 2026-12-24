//! Provisioner tag semantics: subset containment and the reserved
//! `scope`/`owner` keys (spec 06 "Auth handshake"; Coder `MutateTags`
//! equivalent).

use std::collections::BTreeMap;

use uuid::Uuid;

/// Daemon/job tag map. Sorted for deterministic wire and debug output.
pub type Tags = BTreeMap<String, String>;

/// Reserved tag keys.
pub const SCOPE_TAG: &str = "scope";
pub const OWNER_TAG: &str = "owner";
/// Tag scope values.
pub const SCOPE_ORGANIZATION: &str = "organization";
pub const SCOPE_USER: &str = "user";

/// A reserved-tag normalization or validation failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TagError {
    #[error("invalid provisioner scope {0:?}")]
    InvalidScope(String),
    #[error("user-scoped provisioner tags require an authenticated user UUID")]
    MissingUser,
    #[error("invalid user UUID {0:?}")]
    InvalidUser(String),
}

fn declared_scope(tags: &Tags) -> Result<&str, TagError> {
    match tags.get(SCOPE_TAG) {
        None => Ok(SCOPE_ORGANIZATION),
        Some(scope) => match scope.as_str() {
            SCOPE_ORGANIZATION | SCOPE_USER => Ok(scope.as_str()),
            other => Err(TagError::InvalidScope(other.to_string())),
        },
    }
}

fn authenticated_user(user_id: &str) -> Result<Uuid, TagError> {
    let id = Uuid::parse_str(user_id).map_err(|_| TagError::InvalidUser(user_id.to_string()))?;
    if id.is_nil() {
        return Err(TagError::InvalidUser(user_id.to_string()));
    }
    Ok(id)
}

/// Validate the reserved scope without requiring an authenticated user.
/// Missing scope retains the legacy organization default; a present invalid
/// scope is always an error.
pub fn validate_scope(tags: &Tags) -> Result<(), TagError> {
    declared_scope(tags).map(|_| ())
}

/// Normalize the reserved `scope` and `owner` tags.
///
/// Organization jobs/daemons always have `scope=organization, owner=""`.
/// User-scoped jobs/daemons must be given the authenticated, non-nil user
/// UUID; any owner supplied by the caller is replaced. Other tags are
/// preserved. Missing scope defaults to organization, while an invalid scope
/// is rejected rather than silently widening the tag set.
pub fn normalize_tags(tags: &Tags, user_id: Option<&str>) -> Result<Tags, TagError> {
    let scope = declared_scope(tags)?;
    let mut normalized = tags.clone();
    match scope {
        SCOPE_ORGANIZATION => {
            normalized.insert(SCOPE_TAG.to_string(), SCOPE_ORGANIZATION.to_string());
            normalized.insert(OWNER_TAG.to_string(), String::new());
        }
        SCOPE_USER => {
            let user_id = user_id.ok_or(TagError::MissingUser)?;
            let user_id = authenticated_user(user_id)?;
            normalized.insert(SCOPE_TAG.to_string(), SCOPE_USER.to_string());
            normalized.insert(OWNER_TAG.to_string(), user_id.to_string());
        }
        _ => unreachable!("declared_scope validates the scope"),
    }
    Ok(normalized)
}

/// Session daemons are user-scoped regardless of the declared scope. The
/// declared scope is still validated first so malformed input fails closed.
pub fn normalize_session_tags(tags: &Tags, user_id: &str) -> Result<Tags, TagError> {
    validate_scope(tags)?;
    let user_id = authenticated_user(user_id)?;
    let mut forced = tags.clone();
    forced.insert(SCOPE_TAG.to_string(), SCOPE_USER.to_string());
    normalize_tags(&forced, Some(&user_id.to_string()))
}

/// The authenticated user UUID carried by a session daemon key, if present.
pub fn session_user_id(key_id: &str) -> Option<&str> {
    key_id.strip_prefix("session:")
}

/// Normalize daemon tags using only the authenticated key identity. PSK and
/// scoped-key daemons cannot claim user-scoped work before scoped-key user
/// identities exist; session keys supply the authoritative user UUID.
pub fn normalize_daemon_tags(tags: &Tags, key_id: &str) -> Result<Tags, TagError> {
    if let Some(user_id) = session_user_id(key_id) {
        normalize_session_tags(tags, user_id)
    } else {
        normalize_tags(tags, None)
    }
}

/// Return the effective reserved scope/owner pair for matching. Missing
/// reserved keys retain the legacy organization/empty-owner meaning, but a
/// user scope without a valid non-nil UUID owner is never matchable.
fn reserved_scope_owner(tags: &Tags) -> Option<(&str, &str)> {
    let scope = tags
        .get(SCOPE_TAG)
        .map_or(SCOPE_ORGANIZATION, String::as_str);
    let owner = tags.get(OWNER_TAG).map_or("", String::as_str);
    match scope {
        SCOPE_ORGANIZATION if owner.is_empty() => Some((scope, owner)),
        SCOPE_USER => authenticated_user(owner).ok().map(|_| (scope, owner)),
        _ => None,
    }
}

/// Tagset containment with reserved scope/owner isolation.
///
/// Every non-reserved `(k, v)` on the job must appear identically on the
/// daemon. Reserved keys are compared after applying their legacy defaults,
/// so a user job requires both the same scope and the same valid user UUID.
/// An untagged organization job (`scope=organization, owner=""` and no other
/// tags) instead requires an exact daemon tag-set match, matching the
/// acquirer's special case for untagged work. Malformed reserved tags never
/// match.
#[must_use]
pub fn tagset_contains(daemon: &Tags, job: &Tags) -> bool {
    let (Some((daemon_scope, daemon_owner)), Some((job_scope, job_owner))) =
        (reserved_scope_owner(daemon), reserved_scope_owner(job))
    else {
        return false;
    };
    if daemon_scope != job_scope || daemon_owner != job_owner {
        return false;
    }
    let untagged_organization = job_scope == SCOPE_ORGANIZATION
        && job_owner.is_empty()
        && job.keys().all(|key| key == SCOPE_TAG || key == OWNER_TAG);
    if untagged_organization {
        return daemon
            .keys()
            .all(|key| key == SCOPE_TAG || key == OWNER_TAG);
    }
    job.iter().all(|(key, value)| {
        (key == SCOPE_TAG || key == OWNER_TAG)
            || daemon
                .get(key)
                .is_some_and(|daemon_value| daemon_value == value)
    })
}

/// Ensure the reserved scope key defaults to `scope=organization`.
/// Prefer [`normalize_tags`] at trust boundaries so `owner` is normalized too.
pub fn default_scope(tags: &mut Tags) {
    tags.entry(SCOPE_TAG.to_string())
        .or_insert_with(|| SCOPE_ORGANIZATION.to_string());
}

/// Session-token daemons are forcibly user-scoped: `scope=user`,
/// `owner=<authenticated_user_uuid>`, overriding any declared values.
pub fn mutate_tags_for_session(tags: &mut Tags, user_id: &str) -> Result<(), TagError> {
    *tags = normalize_session_tags(tags, user_id)?;
    Ok(())
}

/// Scoped daemon keys carry a fixed tag set; a daemon may declare extra
/// tags, but never drop or rebind the key's bindings.
#[must_use]
pub fn key_tags_satisfied(key_tags: &Tags, declared: &Tags) -> bool {
    key_tags
        .iter()
        .all(|(k, v)| declared.get(k).is_some_and(|dv| dv == v))
}

/// Parse `k1=v1,k2=v2` metadata lists; splits on the first `=` so values
/// may contain `=`. Entries without `=` are rejected.
pub fn parse_tags(raw: &str) -> Result<Tags, String> {
    let mut tags = Tags::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (k, v) = entry
            .split_once('=')
            .ok_or_else(|| format!("tag {entry:?} is not k=v"))?;
        if k.trim().is_empty() {
            return Err(format!("tag {entry:?} has an empty key"));
        }
        tags.insert(k.trim().to_string(), v.trim().to_string());
    }
    Ok(tags)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tags(pairs: &[(&str, &str)]) -> Tags {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    const USER_A: &str = "11111111-1111-4111-8111-111111111111";
    const USER_B: &str = "22222222-2222-4222-8222-222222222222";

    #[test]
    fn containment_is_subset_on_key_and_value_with_scope_isolation() {
        let daemon = tags(&[("scope", "organization"), ("region", "eu")]);
        assert!(!tagset_contains(&daemon, &tags(&[])));
        assert!(tagset_contains(
            &tags(&[("scope", "organization")]),
            &tags(&[])
        ));
        assert!(tagset_contains(&daemon, &tags(&[("region", "eu")])));
        // value mismatch
        assert!(!tagset_contains(&daemon, &tags(&[("region", "us")])));
        // key absent on daemon
        assert!(!tagset_contains(&daemon, &tags(&[("gpu", "true")])));
        // daemon extras are irrelevant
        let user_a = tags(&[("scope", "user"), ("owner", USER_A)]);
        assert!(tagset_contains(&user_a, &user_a));
        assert!(!tagset_contains(&user_a, &tags(&[])));
        assert!(!tagset_contains(
            &daemon,
            &tags(&[("scope", "user"), ("owner", USER_A)])
        ));
        assert!(!tagset_contains(
            &user_a,
            &tags(&[("scope", "user"), ("owner", USER_B)])
        ));
        assert!(!tagset_contains(&user_a, &tags(&[("scope", "user")])));
        assert!(!tagset_contains(
            &tags(&[("scope", "invalid"), ("owner", "")]),
            &tags(&[])
        ));
    }

    #[test]
    fn normalization_pins_reserved_tags_and_rejects_invalid_input() {
        let user_id = Uuid::now_v7().to_string();
        let organization = normalize_tags(&tags(&[("owner", &user_id), ("x", "y")]), None)
            .expect("organization normalization");
        assert_eq!(organization[SCOPE_TAG], SCOPE_ORGANIZATION);
        assert_eq!(organization[OWNER_TAG], "");
        assert_eq!(organization["x"], "y");

        let user = normalize_tags(
            &tags(&[("scope", "user"), ("owner", "spoofed"), ("x", "y")]),
            Some(&user_id),
        )
        .expect("user normalization");
        assert_eq!(user[SCOPE_TAG], SCOPE_USER);
        assert_eq!(user[OWNER_TAG], user_id);
        assert_eq!(user["x"], "y");

        assert!(normalize_tags(&tags(&[("scope", "360noscope")]), Some(&user_id)).is_err());
        assert!(normalize_tags(&tags(&[("scope", "user")]), None).is_err());
        assert!(normalize_tags(&tags(&[("scope", "user")]), Some("not-a-uuid")).is_err());
        assert!(
            normalize_tags(&tags(&[("scope", "user")]), Some(&Uuid::nil().to_string())).is_err()
        );
    }

    #[test]
    fn session_mutation_pins_scope_and_owner() {
        let user_id = Uuid::now_v7().to_string();
        let mut t = tags(&[("scope", "organization"), ("owner", "someone"), ("x", "y")]);
        mutate_tags_for_session(&mut t, &user_id).expect("valid session user");
        assert_eq!(t[SCOPE_TAG], SCOPE_USER);
        assert_eq!(t[OWNER_TAG], user_id);
        assert_eq!(t["x"], "y");

        let mut invalid = tags(&[("scope", "invalid")]);
        assert!(mutate_tags_for_session(&mut invalid, &user_id).is_err());
        assert!(mutate_tags_for_session(&mut Tags::new(), "user-42").is_err());
    }

    #[test]
    fn key_bindings_are_contained_not_replaced() {
        let key = tags(&[("scope", "organization"), ("env", "prod")]);
        assert!(key_tags_satisfied(
            &key,
            &tags(&[("scope", "organization"), ("env", "prod"), ("extra", "1"),])
        ));
        assert!(!key_tags_satisfied(
            &key,
            &tags(&[("scope", "organization")])
        ));
        assert!(!key_tags_satisfied(
            &key,
            &tags(&[("scope", "organization"), ("env", "dev")])
        ));
    }

    #[test]
    fn parse_golden() {
        let t = parse_tags("scope=user, region = us-east=1 ,").expect("parse");
        assert_eq!(t["scope"], "user");
        assert_eq!(t["region"], "us-east=1");
        assert_eq!(t.len(), 2);
        assert!(parse_tags("novalue").is_err());
        assert!(parse_tags("=v").is_err());
    }
}
