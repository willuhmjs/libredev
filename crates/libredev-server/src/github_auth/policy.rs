//! Pure sign-in policy for the GitHub relying-party flow: the org/team
//! gate, email selection, and username derivation. No I/O — the handlers
//! fetch provider data, this module decides, and the decision matrix is
//! fully unit-tested without a network or a database.

use sha2::{Digest as _, Sha256};

use super::provider::{GithubEmail, OrgMembership};

/// Longest username the users table accepts (mirrors
/// `users::validate_username`).
const MAX_USERNAME_LEN: usize = 64;

/// A configured access posture, Coder-semantics:
/// - `allow_everyone` short-circuits the whole gate;
/// - otherwise active memberships in an allowed organization are
///   required, and when teams are configured at least one membership in
///   an allowed team *within a matched organization* is required too.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Gate {
    /// Explicit "everyone with a GitHub account" opt-in.
    pub allow_everyone: bool,
    /// Allowed organization logins, lowercased at parse time.
    pub allowed_organizations: Vec<String>,
    /// Allowed teams as `(org, slug)` pairs, lowercased at parse time.
    pub allowed_teams: Vec<(String, String)>,
}

impl Gate {
    /// Whether the flow must request the `read:org` scope and fetch
    /// memberships (skipped entirely under `allow_everyone`).
    #[must_use]
    pub fn requires_org_lookup(&self) -> bool {
        !self.allow_everyone
            && (!self.allowed_organizations.is_empty() || !self.allowed_teams.is_empty())
    }

    /// Organizations the gate recognizes: the explicit organization list
    /// unioned with the organizations named by allowed teams. (Coder only
    /// matches team orgs against the explicit organization list, which
    /// silently locks everyone out when teams are configured alone; this
    /// lane deliberately treats team organizations as implied.)
    #[must_use]
    pub fn recognized_organizations(&self) -> Vec<String> {
        let mut orgs = self.allowed_organizations.clone();
        orgs.extend(self.allowed_teams.iter().map(|(org, _)| org.clone()));
        orgs
    }

    /// Logins of organizations whose **active** membership satisfies the
    /// organization gate. Pending invitations never count (a pending
    /// membership can be revoked without the member ever having access).
    #[must_use]
    pub fn matched_organizations(&self, memberships: &[OrgMembership]) -> Vec<String> {
        let recognized = self.recognized_organizations();
        memberships
            .iter()
            .filter(|membership| membership.state.eq_ignore_ascii_case("active"))
            .map(|membership| membership.organization.as_str())
            .filter(|organization| {
                recognized
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(organization))
            })
            .map(str::to_lowercase)
            .collect()
    }

    /// Team lookups to perform: configured teams whose organization
    /// already passed the organization gate. Team checks never run
    /// across an organization the user is not an approved member of.
    #[must_use]
    pub fn team_candidates(&self, matched_orgs: &[String]) -> Vec<(String, String)> {
        self.allowed_teams
            .iter()
            .filter(|(organization, _)| {
                matched_orgs
                    .iter()
                    .any(|matched| matched.eq_ignore_ascii_case(organization))
            })
            .cloned()
            .collect()
    }

    /// Parse `allowed_teams` entries (`org/slug`) into lowercased pairs.
    /// Exactly one separator, non-empty, charset-bounded parts; a typo
    /// fails at boot (mount refusal), not at a user's first login.
    ///
    /// # Errors
    ///
    /// Descriptive text naming the offending entry shape (never the
    /// whole list) for any malformed entry.
    pub fn parse_teams(entries: &[String]) -> Result<Vec<(String, String)>, String> {
        entries
            .iter()
            .map(|entry| {
                let entry = entry.trim();
                let Some((org, slug)) = entry.split_once('/') else {
                    return Err(format!("team entry '{entry}' is not org/team-slug"));
                };
                let valid = |part: &str| {
                    !part.is_empty()
                        && part.len() <= 100
                        && part
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                };
                if !valid(org) || !valid(slug) {
                    return Err(format!("team entry '{entry}' has malformed org or slug"));
                }
                Ok((org.to_lowercase(), slug.to_lowercase()))
            })
            .collect()
    }
}

/// The gate decision given already-fetched provider data: matched
/// organizations plus the per-candidate team lookups (in candidate order).
/// Teams are allowed iff every candidate result is false → refuse; any
/// true → admit. No candidates (none configured) → the org gate alone
/// decided.
#[must_use]
pub fn teams_allowed(team_results: &[bool]) -> bool {
    team_results.iter().any(|member| *member)
}

/// Constant-time-ish lowercase compare helper for GitHub logins, which
/// GitHub itself treats case-insensitively.
#[must_use]
pub fn login_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// The account email for a GitHub identity: the **primary and verified**
/// address from `/user/emails`. The public `user.email` field is a
/// display value (unverifiable provenance, optional), never an
/// acceptable identity anchor, so it is deliberately not consulted.
#[must_use]
pub fn select_primary_verified_email(emails: &[GithubEmail]) -> Option<String> {
    emails
        .iter()
        .find(|email| email.primary && email.verified)
        .map(|email| email.email.trim().to_lowercase())
        .filter(|email| !email.is_empty())
}

/// Derive a username from a GitHub login. GitHub logins are
/// case-insensitive alphanumerics with interior hyphens; GitHub
/// Enterprise installs allow more, so anything outside the users-table
/// charset (letters, digits, `_`, `-`) collapses to `-`, runs collapse,
/// and the result is lowercased and length-bounded. An empty result (a
/// login of pure punctuation) falls back to `github`.
#[must_use]
pub fn normalize_username(login: &str) -> String {
    let mut out = String::with_capacity(login.len().min(MAX_USERNAME_LEN));
    for c in login.trim().chars() {
        let mapped = if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            c.to_ascii_lowercase()
        } else {
            '-'
        };
        if !(mapped == '-' && out.ends_with('-')) {
            out.push(mapped);
        }
    }
    let out = out.trim_matches(['-', '_']).to_owned();
    if out.is_empty() {
        return "github".to_owned();
    }
    truncate_username(&out)
}

/// Candidate usernames for provisioning: the plain normalized base, then
/// `-<suffix>` variants until the caller's list runs out. Mirrors the OIDC
/// lane's collision-suffix strategy so a squatted handle still lands a
/// usable account.
#[must_use]
pub fn candidate_usernames<I: IntoIterator<Item = String>>(base: &str, suffixes: I) -> Vec<String> {
    std::iter::once(truncate_username(base))
        .chain(suffixes.into_iter().map(|suffix| {
            let keep = MAX_USERNAME_LEN.saturating_sub(suffix.len() + 1);
            let mut stem: String = base.chars().take(keep).collect();
            while stem.ends_with(['-', '_']) {
                stem.pop();
            }
            format!("{stem}-{suffix}")
        }))
        .collect()
}

/// `count` unambiguous random lowercase suffixes for username candidates.
///
/// # Errors
///
/// Text error when the entropy source fails.
pub fn random_suffixes(count: usize) -> Result<Vec<String>, String> {
    // Unambiguous lowercase alphabet (no l/o/0/i/1 confusion in support
    // tickets), same spirit as the OIDC lane's helper.
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut bytes = [0u8; 4];
        crate::authn::tokens::rand_bytes(&mut bytes).map_err(|error| error.to_string())?;
        out.push(
            bytes
                .iter()
                .map(|byte| ALPHABET[usize::from(*byte) % ALPHABET.len()] as char)
                .collect(),
        );
    }
    Ok(out)
}

/// Stable claim-snapshot hash for audit breadcrumbs (stored on the
/// identity's `claims` jsonb; not a security property, a drift detector).
#[must_use]
pub fn claims_fingerprint(claims: &serde_json::Value) -> String {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD.encode(Sha256::digest(claims.to_string()))
}

fn truncate_username(candidate: &str) -> String {
    let mut stem: String = candidate.chars().take(MAX_USERNAME_LEN).collect();
    while stem.ends_with(['-', '_']) {
        stem.pop();
    }
    stem
}

#[cfg(test)]
mod tests {
    use super::*;

    fn membership(org: &str, state: &str) -> OrgMembership {
        OrgMembership {
            organization: org.to_owned(),
            state: state.to_owned(),
        }
    }

    fn gate(orgs: &[&str], teams: &[&str], everyone: bool) -> Gate {
        Gate {
            allow_everyone: everyone,
            allowed_organizations: orgs.iter().map(|org| (*org).to_owned()).collect(),
            allowed_teams: Gate::parse_teams(
                &teams
                    .iter()
                    .map(|team| (*team).to_owned())
                    .collect::<Vec<_>>(),
            )
            .expect("teams"),
        }
    }

    #[test]
    fn allow_everyone_short_circuits_the_gate() {
        let g = gate(&[], &[], true);
        assert!(!g.requires_org_lookup());
        assert_eq!(g.matched_organizations(&[]), Vec::<String>::new());
    }

    #[test]
    fn organization_gate_requires_active_membership_case_insensitively() {
        let g = gate(&["Acme-Corp"], &[], false);
        assert!(g.requires_org_lookup());
        assert_eq!(
            g.matched_organizations(&[membership("acme-corp", "Active")]),
            vec!["acme-corp".to_owned()]
        );
        assert!(
            g.matched_organizations(&[membership("acme-corp", "pending")])
                .is_empty(),
            "pending invitations never satisfy the gate"
        );
        assert_eq!(
            g.matched_organizations(&[membership("other", "active")]),
            Vec::<String>::new(),
            "unrelated organizations never satisfy the gate"
        );
    }

    #[test]
    fn team_orgs_are_implied_and_candidates_follow_matched_orgs() {
        let g = gate(&["acme"], &["acme/devs", "other/platform"], false);
        // `other` is recognized because a team names it (union posture,
        // documented as a deliberate deviation from Coder's footgun).
        let matched = g.matched_organizations(&[
            membership("acme", "active"),
            membership("other", "active"),
            membership("third", "active"),
        ]);
        assert_eq!(matched, vec!["acme".to_owned(), "other".to_owned()]);
        assert_eq!(
            g.team_candidates(&matched),
            vec![
                ("acme".to_owned(), "devs".to_owned()),
                ("other".to_owned(), "platform".to_owned()),
            ]
        );
        // An org outside the union yields no candidates at all.
        assert_eq!(
            g.team_candidates(&["third".to_owned()]),
            Vec::<(String, String)>::new()
        );
        assert!(!teams_allowed(&[false]));
        assert!(teams_allowed(&[false, true]));
        assert!(!teams_allowed(&[]));
        assert!(!teams_allowed(&[false, false]));
    }

    #[test]
    fn team_parsing_fails_closed_on_shape() {
        assert_eq!(
            Gate::parse_teams(&["Acme/Devs".to_owned()]).expect("ok"),
            vec![("acme".to_owned(), "devs".to_owned())]
        );
        assert!(Gate::parse_teams(&["acme".to_owned()]).is_err());
        assert!(Gate::parse_teams(&["acme/dev/slug".to_owned()]).is_err());
        assert!(Gate::parse_teams(&["/slug".to_owned()]).is_err());
        assert!(Gate::parse_teams(&["acme/".to_owned()]).is_err());
        assert!(Gate::parse_teams(&["ac me/slug".to_owned()]).is_err());
    }

    #[test]
    fn email_selection_requires_primary_and_verified() {
        let email = |addr: &str, primary: bool, verified: bool| GithubEmail {
            email: addr.to_owned(),
            primary,
            verified,
        };
        let emails = vec![
            email("nope@example.com", false, true),
            email("unverified@example.com", true, false),
            email("Right@Example.com", true, true),
        ];
        assert_eq!(
            select_primary_verified_email(&emails).as_deref(),
            Some("right@example.com"),
            "primary+verified wins, lowercased"
        );
        assert_eq!(
            select_primary_verified_email(&[email("solo@example.com", true, false)]),
            None,
            "an unverified primary is a refusal, not a fallback"
        );
        assert_eq!(select_primary_verified_email(&[]), None);
    }

    #[test]
    fn username_normalization_respects_the_users_charset() {
        assert_eq!(normalize_username("Ada-Lovelace"), "ada-lovelace");
        assert_eq!(normalize_username("GH_User_1"), "gh_user_1");
        assert_eq!(normalize_username("weird..name!!"), "weird-name");
        assert_eq!(normalize_username("___"), "github");
        assert_eq!(normalize_username(""), "github");
        let long = "a".repeat(200);
        assert_eq!(normalize_username(&long).len(), 64);
    }

    #[test]
    fn username_candidates_stay_within_the_length_bound() {
        let base = "b".repeat(70);
        let base = truncate_username(&base);
        let candidates = candidate_usernames(&base, vec!["k7pq".to_owned()]);
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].len(), 64);
        assert_eq!(candidates[1].len(), 64);
        assert!(candidates[1].ends_with("-k7pq"));
        assert!(
            candidate_usernames("ada", random_suffixes(10).expect("suffixes"))
                .into_iter()
                .all(|name| name.len() <= 64)
        );
    }
}
