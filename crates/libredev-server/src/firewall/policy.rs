//! Rule vocabulary for the management surface: the validated, normalized
//! rule set a policy version stores, plus the request/response documents.
//! Validation is strict at the boundary (CIDRs must parse, port bounds must
//! be ordered, priorities bounded, rule count capped) because the stored
//! JSON is exactly what agents evaluate: a rule that passes here must match
//! identically at every enforcement point.

use chrono::{DateTime, Utc};
use libredev_agent_api::{Cidr, FirewallAction, FirewallDirection, FirewallProtocol, FirewallRule};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ApiError;

/// Hard cap on rules per policy version: keeps one evaluation pass bounded
/// and one jsonb document well below pathological sizes.
pub const MAX_RULES_PER_POLICY: usize = 128;
/// Lowest accepted priority (lower numbers match first).
pub const MIN_PRIORITY: i32 = i16::MIN as i32;
/// Highest accepted priority.
pub const MAX_PRIORITY: i32 = i16::MAX as i32;
/// Default priority applied when a rule input omits it.
pub const DEFAULT_PRIORITY: i32 = 100;

/// One rule as submitted. `id` is server-minted when omitted; supplying one
/// is only meaningful as a stable identity for `matched_rule` attribution.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub priority: Option<i32>,
    pub action: FirewallAction,
    #[serde(default)]
    pub direction: Option<FirewallDirection>,
    #[serde(default)]
    pub protocol: Option<FirewallProtocol>,
    #[serde(default)]
    pub network: Option<String>,
    #[serde(default)]
    pub port_min: Option<u16>,
    #[serde(default)]
    pub port_max: Option<u16>,
}

/// `PUT /organizations/{organization}/firewall/policy` body: the complete
/// replacement policy. Publishing always mints a new version.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutPolicyRequest {
    pub enabled: bool,
    #[serde(default)]
    pub default_action: Option<FirewallAction>,
    pub rules: Vec<RuleInput>,
}

/// The live policy as the management API and the agent surface both serve
/// it. `version: 0` with no rules means "never published": nothing is
/// enforced, and it is distinct from an explicit disabled policy.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyView {
    pub organization_id: Uuid,
    pub enabled: bool,
    pub default_action: FirewallAction,
    pub version: i32,
    pub rules: Vec<FirewallRule>,
    pub updated_at: Option<DateTime<Utc>>,
}

/// `GET /organizations/{organization}/network/decisions` (and the agent
/// twin) response: one cursor page. `next_sequence_number` replays directly
/// as the next request's `after`.
#[derive(Debug, Clone, Serialize)]
pub struct DecisionPage {
    pub decisions: Vec<super::store::Decision>,
    pub next_sequence_number: i64,
}

/// The version page cap for the history surface.
pub const MAX_VERSION_PAGE: i64 = 100;

fn validation(field: impl Into<String>, detail: impl Into<String>) -> ApiError {
    ApiError::from(
        libredev_common::Error::validation("Invalid agent firewall policy.")
            .with_validation(field, detail),
    )
}

/// Validate and normalize a submitted rule set into the exact documents the
/// version row stores: server-minted ids where omitted, defaulted
/// direction/protocol/priority, CIDRs re-serialized through the parser so
/// stored text is always canonical, and duplicate rule ids refused.
///
/// # Errors
///
/// Returns the first validation refusal as a field-scoped 400 envelope.
pub fn validate_rules(rules: &[RuleInput]) -> Result<Vec<FirewallRule>, ApiError> {
    if rules.len() > MAX_RULES_PER_POLICY {
        return Err(validation(
            "rules",
            format!("a policy carries at most {MAX_RULES_PER_POLICY} rules"),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut validated = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        let id = match rule.id.as_deref().map(str::trim) {
            Some(id) => Uuid::parse_str(id)
                .map_err(|_| {
                    validation(
                        format!("rules[{index}].id"),
                        "rule ids must be UUIDs (omit the field to have one minted)",
                    )
                })?
                .to_string(),
            None => Uuid::now_v7().to_string(),
        };
        if !seen.insert(id.clone()) {
            return Err(validation(
                format!("rules[{index}].id"),
                "rule ids must be unique within one policy",
            ));
        }
        let priority = rule.priority.unwrap_or(DEFAULT_PRIORITY);
        if !(MIN_PRIORITY..=MAX_PRIORITY).contains(&priority) {
            return Err(validation(
                format!("rules[{index}].priority"),
                format!("priority must be between {MIN_PRIORITY} and {MAX_PRIORITY}"),
            ));
        }
        let network = match rule.network.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(cidr) => {
                // The parse certifies the text; the trimmed text is what
                // stores and ships, so agents evaluate exactly what the
                // operator wrote (validated, never silently rewritten).
                Cidr::parse(cidr)
                    .map_err(|problem| validation(format!("rules[{index}].network"), problem))?;
                Some(cidr.to_owned())
            }
        };
        if let (Some(min), Some(max)) = (rule.port_min, rule.port_max)
            && min > max
        {
            return Err(validation(
                format!("rules[{index}].port_min"),
                "port_min must not exceed port_max",
            ));
        }
        validated.push(FirewallRule {
            id,
            priority,
            action: rule.action,
            direction: rule.direction.unwrap_or(FirewallDirection::Outbound),
            protocol: rule.protocol.unwrap_or(FirewallProtocol::Any),
            network,
            port_min: rule.port_min,
            port_max: rule.port_max,
        });
    }
    Ok(validated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rule(value: serde_json::Value) -> RuleInput {
        serde_json::from_value(value).expect("rule input decodes")
    }

    fn denied_field(error: &ApiError) -> String {
        error
            .error
            .validations()
            .first()
            .expect("a field-scoped validation")
            .field
            .clone()
    }

    #[test]
    fn defaults_are_fail_closed_and_ids_are_minted() {
        let rules = validate_rules(&[rule(json!({"action": "deny"}))]).expect("valid");
        assert_eq!(rules.len(), 1);
        let rule = &rules[0];
        assert!(!rule.id.is_empty());
        assert_eq!(rule.priority, DEFAULT_PRIORITY);
        // Direction defaults to the agent's only reporting vantage; the
        // protocol stays open so an omitted field never silently under- or
        // over-matches.
        assert_eq!(rule.direction, FirewallDirection::Outbound);
        assert_eq!(rule.protocol, FirewallProtocol::Any);
        assert_eq!(rule.network, None);
    }

    #[test]
    fn ids_must_be_uuids_and_unique() {
        let error = validate_rules(&[rule(json!({"action": "allow", "id": "rule-1"}))])
            .expect_err("non-uuid id refused");
        assert_eq!(denied_field(&error), "rules[0].id");
        let id = Uuid::now_v7().to_string();
        let error = validate_rules(&[
            rule(json!({"action": "allow", "id": &id})),
            rule(json!({"action": "deny", "id": &id})),
        ])
        .expect_err("duplicate id refused");
        assert_eq!(denied_field(&error), "rules[1].id");
    }

    #[test]
    fn cidrs_must_parse_and_stay_in_family() {
        assert!(
            validate_rules(&[rule(json!({"action": "allow", "network": "10.0.0.0/8"}))]).is_ok()
        );
        assert!(validate_rules(&[rule(json!({"action": "allow", "network": "fd00::/8"}))]).is_ok());
        for bad in [
            "10.0.0.0",
            "10.0.0.0/33",
            "fd00::/129",
            "https://x/",
            "10.0.0.0/abc",
        ] {
            let error = validate_rules(&[rule(json!({"action": "allow", "network": bad}))])
                .expect_err("{bad} refused");
            assert_eq!(denied_field(&error), "rules[0].network", "{bad}");
        }
    }

    #[test]
    fn ports_priorities_and_size_are_bounded() {
        let error = validate_rules(&[rule(json!({
            "action": "deny", "port_min": 443, "port_max": 80
        }))])
        .expect_err("inverted port range refused");
        assert_eq!(denied_field(&error), "rules[0].port_min");
        let error = validate_rules(&[rule(json!({
            "action": "deny", "priority": MAX_PRIORITY + 1
        }))])
        .expect_err("priority out of range refused");
        assert_eq!(denied_field(&error), "rules[0].priority");
        let many = vec![rule(json!({"action": "deny"})); MAX_RULES_PER_POLICY + 1];
        let error = validate_rules(&many).expect_err("oversized policy refused");
        assert_eq!(denied_field(&error), "rules");
        let exact = vec![rule(json!({"action": "deny"})); MAX_RULES_PER_POLICY];
        assert_eq!(
            validate_rules(&exact).expect("cap is inclusive").len(),
            MAX_RULES_PER_POLICY
        );
    }

    #[test]
    fn unknown_fields_are_rejected_at_the_boundary() {
        // The deny_unknown_fields posture keeps rule vocabulary from drifting
        // silently into stored versions that agents cannot evaluate.
        assert!(
            serde_json::from_value::<RuleInput>(json!({"action": "allow", "cidr": "10/8"}))
                .is_err()
        );
    }
}
