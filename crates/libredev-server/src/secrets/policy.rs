//! The single centralized delivery resolution policy (spec 18 section 1.6).
//!
//! Both the build-time injection path and the agent-manifest path call
//! [`resolve_delivery`], so the two views can never disagree. Rules, matching
//! the reference `workspacesecrets.Resolve`:
//!
//! - Build secrets claim targets before user secrets, so they win shared
//!   `env_name` and `file_path` targets.
//! - Disabled user secrets are never delivered and neither replace nor get
//!   replaced by another secret.
//! - Cleared candidates (value `None`) are never delivered and claim nothing.
//! - File targets can be blocked deployment-wide with
//!   [`FilePathPolicy::Blocked`]; env targets still deliver.
//! - Env names compare exactly. File paths compare after lexical cleaning, so
//!   `~/a//b` and `~/a/b` collide but `~/a` and `/home/u/a` do not.

use std::collections::HashMap;

use uuid::Uuid;

use libredev_agent_api::SecretSpec;

use super::model::{
    CandidateOrigin, DeliveredSecret, DeliveryCandidate, DeliveryPolicy, FilePathPolicy,
};

/// Resolve the delivery outcome of one build's candidate set.
///
/// Build-origin candidates are processed first (in input order), then
/// user-origin candidates (in input order). The returned vector keeps the
/// caller's input order so both consumers can index their own rows.
#[must_use]
pub fn resolve_delivery(
    candidates: &[DeliveryCandidate],
    policy: &DeliveryPolicy,
) -> Vec<DeliveredSecret> {
    let mut env_owner: HashMap<String, Uuid> = HashMap::new();
    let mut file_owner: HashMap<String, Uuid> = HashMap::new();

    let mut resolve_one = |candidate: &DeliveryCandidate| -> DeliveredSecret {
        let mut delivered = DeliveredSecret {
            id: candidate.id,
            origin: candidate.origin,
            name: candidate.name.clone(),
            delivered_env_name: None,
            delivered_file_path: None,
            env_replaced_by: None,
            file_replaced_by: None,
            value: if candidate.enabled && candidate.value.is_some() {
                candidate.value.clone()
            } else {
                None
            },
        };
        // Disabled or cleared secrets never claim a target, so they cannot
        // displace a healthy secret sharing the same target.
        if !candidate.enabled || candidate.value.is_none() {
            return delivered;
        }
        if let Some(owner) = claim(&mut env_owner, &candidate.env_name, candidate.id) {
            delivered.env_replaced_by = Some(owner);
        } else if !candidate.env_name.is_empty() {
            delivered.delivered_env_name = Some(candidate.env_name.clone());
        }
        let file_target = match policy.file_path {
            FilePathPolicy::Allowed => candidate.file_path.as_str(),
            FilePathPolicy::Blocked => "",
        };
        let key = clean_file_path(file_target);
        if let Some(owner) = claim(&mut file_owner, &key, candidate.id) {
            delivered.file_replaced_by = Some(owner);
        } else if !key.is_empty() {
            delivered.delivered_file_path = Some(candidate.file_path.clone());
        }
        delivered
    };

    let mut outcomes: Vec<Option<DeliveredSecret>> = vec![None; candidates.len()];
    for pass in [CandidateOrigin::Build, CandidateOrigin::User] {
        for (index, candidate) in candidates.iter().enumerate() {
            if candidate.origin == pass {
                outcomes[index] = Some(resolve_one(candidate));
            }
        }
    }
    outcomes.into_iter().flatten().collect()
}

/// Try to claim `key` for `id`. Returns the existing owner when the key was
/// already taken; claims nothing for an empty key.
fn claim(owners: &mut HashMap<String, Uuid>, key: &str, id: Uuid) -> Option<Uuid> {
    if key.is_empty() {
        return None;
    }
    if let Some(owner) = owners.get(key) {
        return Some(*owner);
    }
    owners.insert(key.to_owned(), id);
    None
}

/// Lexical path cleaning used as the collision key for `file_path` targets.
/// Mirrors Go's `path.Clean` semantics on `/` separators without expanding
/// the agent's home directory, so `~/x` and `/home/user/x` are not matched
/// server-side. A leading `~` segment is treated as an ordinary segment.
#[must_use]
pub fn clean_file_path(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let rooted = path.starts_with('/');
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if segments.last().is_some_and(|last| *last != "..") {
                    segments.pop();
                } else if !rooted {
                    segments.push("..");
                }
            }
            other => segments.push(other),
        }
    }
    let joined = segments.join("/");
    if rooted { format!("/{joined}") } else { joined }
}

/// Project resolved secrets onto the agent manifest contract: one
/// `SecretSpec` per delivered target.
///
/// The agent applies `name`-as-env-var when `file_path` is empty and writes
/// file contents when `file_path` is set (`libredev-agent` config and
/// startup). A secret delivered on both targets therefore becomes two specs:
/// an env spec (`name` is the env var name, `file_path` empty) and a file
/// spec (`name` is the secret name, `file_path` set). Plaintext values are
/// exposed here by design: this is the runtime injection channel
/// (spec 18 section 1.15).
#[must_use]
pub fn manifest_specs(resolved: &[DeliveredSecret]) -> Vec<SecretSpec> {
    let mut specs = Vec::new();
    for secret in resolved {
        let Some(value) = secret.value.as_ref().filter(|_| secret.delivered()) else {
            continue;
        };
        if let Some(env_name) = secret.delivered_env_name.as_ref() {
            specs.push(SecretSpec {
                name: env_name.clone(),
                value: value.expose().to_owned(),
                file_path: String::new(),
            });
        }
        if let Some(file_path) = secret.delivered_file_path.as_ref() {
            specs.push(SecretSpec {
                name: secret.name.clone(),
                value: value.expose().to_owned(),
                file_path: file_path.clone(),
            });
        }
    }
    specs
}
