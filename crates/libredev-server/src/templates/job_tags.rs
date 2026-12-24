//! Provisioner-tag intake for template import and dry-run jobs.
//!
//! Both job kinds persist their routing tags on `provisioner_jobs.tags`, and
//! the daemon claim predicate (`libredev_provisionerd::store`) matches a
//! daemon against those stored values, so the semantics below define which
//! row a tagged daemon actually acquires:
//!
//! - A request body may carry an optional `provisioner_tags` map. Omitted
//!   means *inherit*: the dry run copies the target version's import-job
//!   tags, and an import copies the template's active-version import-job
//!   tags (falling back to the organization default when the template has
//!   no active version). An explicit map — including an empty one — always
//!   overrides inheritance.
//! - The reserved `scope`/`owner` keys are never trusted from the wire and
//!   are re-pinned server-side through [`libredev_provisionerd::tags`]
//!   against the authenticated submitter: `scope=organization` (the default
//!   when absent) always carries `owner=""`, and `scope=user` always pins
//!   `owner` to the submitter's own user id.
//! - A *submitted* non-empty `owner` that names anyone other than the
//!   authenticated user is a reserved-owner spoofing attempt and is refused
//!   with a field validation error instead of being silently rewritten;
//!   an *inherited* owner is not a claim, so it is re-pinned, not refused
//!   (importing with `scope=user` into the submitter's identity is the
//!   documented effect of active-version inheritance).
//! - An invalid `scope` value is refused rather than silently widened, and
//!   unknown keys pass through untouched: matching is exact-key/value
//!   subset containment on the non-reserved keys.

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use libredev_provisionerd::tags::{
    OWNER_TAG, SCOPE_ORGANIZATION, SCOPE_TAG, SCOPE_USER, TagError, Tags, normalize_tags,
};

use crate::ApiError;

use super::handlers::validation_field;

/// Validation field prefix shared by both job bodies.
pub(crate) const TAGS_FIELD: &str = "provisioner_tags";
/// Validation field for a spoofed reserved owner.
pub(crate) const OWNER_FIELD: &str = "provisioner_tags.owner";
/// Validation field for a malformed reserved scope.
pub(crate) const SCOPE_FIELD: &str = "provisioner_tags.scope";

/// The organization-scope default every untagged template job carries:
/// exactly the row the durable store inserts today for imports without any
/// tag input, so the inherit-fallback path never changes today's wire.
pub(crate) fn organization_job_tags() -> Tags {
    Tags::from([
        (SCOPE_TAG.to_string(), SCOPE_ORGANIZATION.to_string()),
        (OWNER_TAG.to_string(), String::new()),
    ])
}

fn tag_error(error: TagError) -> ApiError {
    match error {
        TagError::InvalidScope(scope) => validation_field(
            SCOPE_FIELD,
            format!("expected {SCOPE_ORGANIZATION} or {SCOPE_USER}, got {scope:?}"),
        ),
        TagError::MissingUser | TagError::InvalidUser(_) => validation_field(
            SCOPE_FIELD,
            format!("{SCOPE_USER} scope requires an authenticated user"),
        ),
    }
}

/// Normalize a caller-submitted tag map against the authenticated submitter.
///
/// Refuses a non-empty submitted `owner` that does not name the submitter
/// (a reserved-owner spoofing claim) and an unknown `scope` value, then
/// pins the reserved pair through the provisioner tag engine: organization
/// scope forces `owner=""`, user scope forces `owner=<submitter>`.
///
/// # Errors
///
/// Returns `VALIDATION_FAILED` 400s naming `provisioner_tags.owner` or
/// `provisioner_tags.scope` for the refusals above.
pub(crate) fn normalize_submitted_tags(submitted: &Tags, user_id: Uuid) -> Result<Tags, ApiError> {
    if let Some(owner) = submitted.get(OWNER_TAG)
        && !owner.is_empty()
        && owner != &user_id.to_string()
    {
        return Err(validation_field(
            OWNER_FIELD,
            "the server pins the reserved `owner` tag to the authenticated submitter; \
             a user-scoped job can only be owned by its creator",
        ));
    }
    normalize_tags(submitted, Some(&user_id.to_string())).map_err(tag_error)
}

/// Normalize tags read back from already-persisted job state (inheritance).
///
/// These values are server-authored, not caller claims, so no spoofing
/// refusal applies: a carried-over user-scope `owner` is re-pinned to the
/// current submitter instead, which is what keeps a re-import claimable by
/// the importer's own daemons and never by the previous owner's identity
/// check alone. Invalid persisted scope values still fail closed.
///
/// # Errors
///
/// Returns `VALIDATION_FAILED` 400 when persisted tags carry an invalid
/// scope (malformed stored state — never a silently widened job).
pub(crate) fn normalize_inherited_tags(inherited: &Tags, user_id: Uuid) -> Result<Tags, ApiError> {
    normalize_tags(inherited, Some(&user_id.to_string())).map_err(tag_error)
}

/// Decode a persisted `provisioner_jobs.tags` jsonb value into the tag map.
/// Non-string entries decode into a rejectable map by serde: the tag engine
/// only accepts string values, so anything else fails closed at
/// normalization instead of coercing.
///
/// # Errors
///
/// Returns an internal 500 when stored job tags are not a tag map.
pub(crate) fn decode_job_tags(value: &Value) -> Result<Tags, ApiError> {
    serde_json::from_value(value.clone()).map_err(|error| {
        ApiError::from(libredev_common::Error::from_source(
            "decode provisioner job tags",
            Box::new(error),
        ))
    })
}

/// The active version's import-job tags for one template, when the template
/// has an active version whose import job row exists. The read binds
/// `template.id` end to end, so inheritance can never reach another
/// template's — and by construction another organization's — job row.
///
/// # Errors
///
/// Returns an internal 500 on storage failure or malformed stored tags.
pub(crate) async fn active_version_job_tags(
    pool: &PgPool,
    template_id: Uuid,
) -> Result<Option<Tags>, ApiError> {
    let tags: Option<Value> = sqlx::query_scalar(
        "SELECT j.tags FROM template_versions v \
         JOIN templates t ON t.id = $1 AND t.active_version_id = v.id \
              AND t.deleted_at IS NULL \
         JOIN provisioner_jobs j ON j.id = v.import_job_id",
    )
    .bind(template_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| {
        ApiError::from(libredev_common::Error::from_source(
            "read active-version import tags",
            Box::new(error),
        ))
    })?;
    tags.as_ref().map(decode_job_tags).transpose()
}

/// Persist computed tags on the import job the store just created, on the
/// handler's open transaction. Skips the write when the computed tags are
/// exactly what the durable store already inserted (the organization
/// default), so the common tagless publish keeps one fewer statement. The
/// store's `provisioner_job_posted` wake-up deliberately carries only the
/// job id for waking: daemons re-read the row at claim time, so updating
/// the tags before commit is race-free from the acquirer's side.
///
/// # Errors
///
/// Propagates the storage failure.
pub(crate) async fn stamp_import_job_tags(
    conn: &mut sqlx::PgConnection,
    job_id: Uuid,
    tags: &Tags,
) -> Result<(), sqlx::Error> {
    if *tags == organization_job_tags() {
        return Ok(());
    }
    let value = serde_json::to_value(tags).unwrap_or_else(|_| serde_json::json!({}));
    sqlx::query(
        "UPDATE provisioner_jobs SET tags = $2 \
         WHERE id = $1 AND job_type = 'template_version_import'",
    )
    .bind(job_id)
    .bind(value)
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER_A: &str = "11111111-1111-4111-8111-111111111111";
    const USER_B: &str = "22222222-2222-4222-8222-222222222222";

    fn user(id: &str) -> Uuid {
        Uuid::parse_str(id).expect("uuid")
    }

    fn tags(pairs: &[(&str, &str)]) -> Tags {
        pairs
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    fn validations(error: &ApiError) -> Vec<String> {
        error
            .error
            .validations()
            .iter()
            .map(|entry| entry.field.clone())
            .collect()
    }

    #[test]
    fn submitted_tags_pin_the_reserved_pair_to_the_submitter() {
        // Absent scope is the organization default; a submitted owner is
        // dropped for organization jobs that do not claim an owner.
        let organization = normalize_submitted_tags(&tags(&[("region", "eu")]), user(USER_A))
            .expect("organization normalization");
        assert_eq!(organization[SCOPE_TAG], SCOPE_ORGANIZATION);
        assert_eq!(organization[OWNER_TAG], "");
        assert_eq!(organization["region"], "eu");

        // A consistent user claim keeps user scope and pins the owner.
        let claimed = normalize_submitted_tags(
            &tags(&[("scope", "user"), ("owner", USER_A), ("tier", "gold")]),
            user(USER_A),
        )
        .expect("user normalization");
        assert_eq!(claimed[SCOPE_TAG], SCOPE_USER);
        assert_eq!(claimed[OWNER_TAG], USER_A);
        assert_eq!(claimed["tier"], "gold");

        // An explicit empty override forces the organization default.
        let forced = normalize_submitted_tags(&Tags::new(), user(USER_A)).expect("forced org");
        assert_eq!(forced, organization_job_tags());
    }

    #[test]
    fn reserved_owner_spoofing_is_refused_not_silently_rewritten() {
        for submitted in [
            // Foreign owner on a user-scoped job.
            tags(&[("scope", "user"), ("owner", USER_B)]),
            // Foreign owner without a scope yet.
            tags(&[("owner", USER_B)]),
            // Foreign owner alongside other routing tags.
            tags(&[("scope", "user"), ("region", "eu"), ("owner", USER_B)]),
        ] {
            let error = normalize_submitted_tags(&submitted, user(USER_A))
                .expect_err("spoofed owner must be refused");
            assert_eq!(validations(&error), vec![OWNER_FIELD.to_owned()]);
        }
        // The submitter's own UUID is not a spoof.
        assert!(normalize_submitted_tags(&tags(&[("owner", USER_A)]), user(USER_A)).is_ok());
        // An empty owner is the organization spelling, not a claim.
        assert!(normalize_submitted_tags(&tags(&[("owner", "")]), user(USER_A)).is_ok());
    }

    #[test]
    fn invalid_scope_fails_closed_on_both_intake_paths() {
        let submitted = normalize_submitted_tags(&tags(&[("scope", "production")]), user(USER_A))
            .expect_err("unknown scope is not silently widened");
        assert_eq!(validations(&submitted), vec![SCOPE_FIELD.to_owned()]);
        let inherited =
            normalize_inherited_tags(&tags(&[("scope", "nope")]), user(USER_A)).expect_err("nope");
        assert_eq!(validations(&inherited), vec![SCOPE_FIELD.to_owned()]);
    }

    #[test]
    fn inherited_user_scope_rebinds_the_owner_to_the_submitter() {
        // Inheritance never carries a foreign owner claim forward: the
        // reserved pair is re-pinned to whoever publishes.
        let rebound =
            normalize_inherited_tags(&tags(&[("scope", "user"), ("owner", USER_B)]), user(USER_A))
                .expect("rebind");
        assert_eq!(rebound[SCOPE_TAG], SCOPE_USER);
        assert_eq!(rebound[OWNER_TAG], USER_A);
    }

    #[test]
    fn stamped_rows_match_exactly_the_daemons_the_acquirer_would_pick() {
        // Same containment the daemon claim store applies (`tagset_contains`),
        // asserted against what this intake actually persists. Daemon maps
        // are raw registrations: reserved defaults apply at match time.
        use libredev_provisionerd::tags::tagset_contains;

        let organization = organization_job_tags();

        // A submitted organization job with custom keys is claimable by the
        // tagged daemon, not by untagged or differently-tagged daemons.
        let job =
            normalize_submitted_tags(&tags(&[("region", "eu")]), user(USER_A)).expect("normalize");
        assert!(tagset_contains(&tags(&[("region", "eu")]), &job));
        assert!(!tagset_contains(&tags(&[]), &job));
        assert!(!tagset_contains(&tags(&[("region", "us")]), &job));

        // The untagged organization row (both the plain default and an
        // explicit empty override) keeps today's exact-match semantics:
        // only untagged organization daemons acquire it.
        assert!(tagset_contains(&tags(&[]), &organization));
        let forced = normalize_submitted_tags(&Tags::new(), user(USER_A)).expect("forced org");
        assert_eq!(forced, organization);
        assert!(tagset_contains(&tags(&[]), &forced));
        assert!(!tagset_contains(&tags(&[("region", "eu")]), &forced));

        // A user-scoped job (submitted or inherited) reaches only that
        // owner's user daemons — never another user's and never the
        // organization pool.
        let mine = normalize_submitted_tags(
            &tags(&[("scope", "user"), ("owner", USER_A), ("tier", "gold")]),
            user(USER_A),
        )
        .expect("user scope");
        assert!(tagset_contains(
            &tags(&[("scope", "user"), ("tier", "gold"), ("owner", USER_A)]),
            &mine
        ));
        assert!(!tagset_contains(
            &tags(&[("scope", "user"), ("tier", "gold"), ("owner", USER_B)]),
            &mine
        ));
        assert!(!tagset_contains(&tags(&[("tier", "gold")]), &mine));
    }
}
