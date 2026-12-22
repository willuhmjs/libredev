//! Provisioner tag semantics: subset containment and the reserved
//! `scope`/`owner` keys (spec 06 "Auth handshake"; Coder `MutateTags`
//! equivalent).

use std::collections::BTreeMap;

/// Daemon/job tag map. Sorted for deterministic wire and debug output.
pub type Tags = BTreeMap<String, String>;

/// Reserved tag keys.
pub const SCOPE_TAG: &str = "scope";
pub const OWNER_TAG: &str = "owner";
/// Tag scope values.
pub const SCOPE_ORGANIZATION: &str = "organization";
pub const SCOPE_USER: &str = "user";

/// Tagset containment: every `(k, v)` on the job must appear identically
/// on the daemon. A job with no tags is claimable by any daemon.
#[must_use]
pub fn tagset_contains(daemon: &Tags, job: &Tags) -> bool {
    job.iter()
        .all(|(k, v)| daemon.get(k).is_some_and(|dv| dv == v))
}

/// Ensure the reserved scope key defaults to `scope=organization`.
pub fn default_scope(tags: &mut Tags) {
    tags.entry(SCOPE_TAG.to_string())
        .or_insert_with(|| SCOPE_ORGANIZATION.to_string());
}

/// Session-token daemons are forcibly user-scoped: `scope=user`,
/// `owner=<user_id>`, overriding any declared values.
pub fn mutate_tags_for_session(tags: &mut Tags, user_id: &str) {
    tags.insert(SCOPE_TAG.to_string(), SCOPE_USER.to_string());
    tags.insert(OWNER_TAG.to_string(), user_id.to_string());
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

    #[test]
    fn containment_is_subset_on_key_and_value() {
        let daemon = tags(&[("scope", "organization"), ("region", "eu")]);
        assert!(tagset_contains(&daemon, &tags(&[])));
        assert!(tagset_contains(&daemon, &tags(&[("region", "eu")])));
        // value mismatch
        assert!(!tagset_contains(&daemon, &tags(&[("region", "us")])));
        // key absent on daemon
        assert!(!tagset_contains(&daemon, &tags(&[("gpu", "true")])));
        // daemon extras are irrelevant
        assert!(tagset_contains(
            &tags(&[("scope", "user"), ("owner", "u1")]),
            &tags(&[("scope", "user"), ("owner", "u1")])
        ));
    }

    #[test]
    fn session_mutation_pins_scope_and_owner() {
        let mut t = tags(&[("scope", "organization"), ("owner", "someone"), ("x", "y")]);
        mutate_tags_for_session(&mut t, "user-42");
        assert_eq!(t[SCOPE_TAG], SCOPE_USER);
        assert_eq!(t[OWNER_TAG], "user-42");
        assert_eq!(t["x"], "y");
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
