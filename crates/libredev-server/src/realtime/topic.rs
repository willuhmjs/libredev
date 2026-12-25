//! The validated topic grammar (spec 21 section 2.1).
//!
//! A [`Topic`] is a bounded-name string built only through constructors.
//! The wire channel is `LISTEN`-safe: it must match `^[a-z0-9_:.-]{1,255}$`
//! so it can be embedded (quote-literal style) into `LISTEN` statements,
//! which like Postgres itself cannot take a bind parameter for the channel
//! name. Publishers use `SELECT pg_notify($1, $2)`, where binding is fine;
//! the grammar is enforced identically on both paths.
//!
//! v1 topic table (spec 21 section 2.1, mirrored from Coder's channel
//! inventory):
//!
//! | Constructor             | Wire channel                     | Payload        |
//! |-------------------------|----------------------------------|----------------|
//! | `Topic::workspace_owner`| `workspace_owner:<uuid>`         | build/lifecycle wake (may be empty) |
//! | `Topic::workspace_updates_all` | `workspace_updates:all`  | build update   |
//! | `Topic::provisioner_job_posted` | `provisioner_job_posted` | `{org, kinds, tags}` wake |
//! | `Topic::job_logs`       | `job_logs:<uuid>`                | byte-offset wake |
//! | `Topic::agent_logs`     | `agent_logs:<uuid>`              | `{created_after}` wake |
//! | `Topic::agent_metadata` | `agent_metadata:<uuid>`          | none (signal)  |
//! | `Topic::agent_metadata_batch` | `agent_metadata:batch`     | changed-agent-id set (batched, 8 KB chunks) |
//! | `Topic::notification`   | `notification:<uuid>`            | JSON notification |
//! | `Topic::prebuild_reinit` | `prebuild_reinit:<uuid>`       | `{workspace_id, build_id, change}` wake |
//! | `Topic::coordination_wake` | `coordination:wake:<shard>`  | `{agent_id}` hint (R5.3-B seam) |
//! | `Topic::probe`          | `pubsub:probe`                   | probe sequence |

use std::fmt;

use uuid::Uuid;

/// Maximum channel length, per the grammar (spec 21 section 2.1 rule 3).
pub const MAX_TOPIC_LEN: usize = 255;

/// Why a string is not a valid topic channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopicError {
    /// Empty or longer than [`MAX_TOPIC_LEN`].
    BadLength,
    /// A character outside `^[a-z0-9_:.-]$`.
    BadCharacter(char),
    /// The shape does not match any registered topic family.
    UnknownShape,
}

impl fmt::Display for TopicError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadLength => write!(formatter, "topic must be 1..={MAX_TOPIC_LEN} bytes"),
            Self::BadCharacter(c) => {
                write!(formatter, "topic character {c:?} outside [a-z0-9_:.-]")
            }
            Self::UnknownShape => write!(formatter, "topic does not match a registered family"),
        }
    }
}

impl std::error::Error for TopicError {}

/// Fixed channels (no parameters).
const WORKSPACE_UPDATES_ALL: &str = "workspace_updates:all";
const PROVISIONER_JOB_POSTED: &str = "provisioner_job_posted";
const AGENT_METADATA_BATCH: &str = "agent_metadata:batch";
const PROBE: &str = "pubsub:probe";

/// A validated pubsub channel name (spec 21 section 2.1).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Topic(String);

impl Topic {
    /// Per-owner workspace watch channel: `workspace_owner:<owner_id>`.
    /// Owner-scoping bounds `LISTEN`-channel cardinality by user count
    /// (Coder's `wspubsub` design).
    #[must_use]
    pub fn workspace_owner(owner_id: Uuid) -> Self {
        Self::typed("workspace_owner", owner_id)
    }

    /// Global build-update channel for dashboards (`workspace_updates:all`).
    #[must_use]
    pub fn workspace_updates_all() -> Self {
        Self(WORKSPACE_UPDATES_ALL.to_owned())
    }

    /// Provisioner acquirer wake channel.
    #[must_use]
    pub fn provisioner_job_posted() -> Self {
        Self(PROVISIONER_JOB_POSTED.to_owned())
    }

    /// Build-log follow wake: `job_logs:<job_id>`.
    #[must_use]
    pub fn job_logs(job_id: Uuid) -> Self {
        Self::typed("job_logs", job_id)
    }

    /// Agent log follow wake: `agent_logs:<agent_id>`.
    #[must_use]
    pub fn agent_logs(agent_id: Uuid) -> Self {
        Self::typed("agent_logs", agent_id)
    }

    /// Agent metadata watch signal: `agent_metadata:<agent_id>`.
    #[must_use]
    pub fn agent_metadata(agent_id: Uuid) -> Self {
        Self::typed("agent_metadata", agent_id)
    }

    /// Batched metadata fanout wire channel (spec 21 section 2.4: the
    /// metadatabatcher's O(1) NOTIFY topic).
    #[must_use]
    pub fn agent_metadata_batch() -> Self {
        Self(AGENT_METADATA_BATCH.to_owned())
    }

    /// Inbox stream: `notification:<user_id>`. The one topic that carries
    /// data (the notification JSON), because replay is cheap and delivery
    /// is idempotent (spec 21 section 2.1 rule 1).
    #[must_use]
    pub fn notification(user_id: Uuid) -> Self {
        Self::typed("notification", user_id)
    }

    /// Prebuild-claim reinit watch: `prebuild_reinit:<workspace_id>`.
    /// The payload is only an identity hint; consumers re-read the durable
    /// reinit row before deriving an event or terminal conflict.
    #[must_use]
    pub fn prebuild_reinit(workspace_id: Uuid) -> Self {
        Self::typed("prebuild_reinit", workspace_id)
    }

    /// Mesh coordination wake for shard `shard` (`coordination:wake:<n>`);
    /// consumed by the R5.3-B coordination/mesh lanes.
    #[must_use]
    pub fn coordination_wake(shard: u32) -> Self {
        Self(format!("coordination:wake:{shard}"))
    }

    /// RTT probe channel (spec 21 section 2.1 rule 5).
    #[must_use]
    pub fn probe() -> Self {
        Self(PROBE.to_owned())
    }

    /// Validate a wire channel against the grammar and the registered
    /// families. This is the parser for anything untrusted (and the
    /// self-check the `LISTEN` supervisor uses on its own set).
    ///
    /// # Errors
    ///
    /// Returns [`TopicError`] when the string is not a valid channel.
    pub fn parse(raw: &str) -> Result<Self, TopicError> {
        validate_grammar(raw)?;
        if raw == WORKSPACE_UPDATES_ALL
            || raw == PROVISIONER_JOB_POSTED
            || raw == AGENT_METADATA_BATCH
            || raw == PROBE
        {
            return Ok(Self(raw.to_owned()));
        }
        if raw.starts_with("coordination:wake:") {
            let shard = raw.rsplit(':').next().unwrap_or_default();
            if !shard.is_empty()
                && shard.len() <= 10
                && shard.chars().all(|c| c.is_ascii_digit())
                && shard.parse::<u32>().is_ok()
            {
                return Ok(Self(raw.to_owned()));
            }
            return Err(TopicError::UnknownShape);
        }
        for prefix in [
            "workspace_owner:",
            "job_logs:",
            "agent_logs:",
            "agent_metadata:",
            "notification:",
            "prebuild_reinit:",
        ] {
            if let Some(rest) = raw.strip_prefix(prefix) {
                return parse_uuid(rest).map(|canonical| Self(format!("{prefix}{canonical}")));
            }
        }
        Err(TopicError::UnknownShape)
    }

    fn typed(prefix: &str, id: Uuid) -> Self {
        Self(format!("{prefix}:{id}"))
    }

    /// The wire channel string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Topic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The canonical lowercase-hyphenated form of a uuid segment: the same
/// spelling the constructors produce, so parsed and built topics compare
/// equal.
fn parse_uuid(raw: &str) -> Result<String, TopicError> {
    Uuid::parse_str(raw)
        .map(|id| id.as_hyphenated().to_string())
        .map_err(|_| TopicError::UnknownShape)
}

/// The `LISTEN`-safe grammar: `^[a-z0-9_:.-]{1,255}$` (spec 21 section 2.1
/// rule 3, verbatim).
fn validate_grammar(raw: &str) -> Result<(), TopicError> {
    if raw.is_empty() || raw.len() > MAX_TOPIC_LEN {
        return Err(TopicError::BadLength);
    }
    raw.chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | ':' | '.' | '-'))
        .then_some(())
        .ok_or_else(|| {
            let bad = raw
                .chars()
                .find(|c| {
                    !(c.is_ascii_lowercase()
                        || c.is_ascii_digit()
                        || matches!(c, '_' | ':' | '.' | '-'))
                })
                .expect("a failing character exists when the check failed");
            TopicError::BadCharacter(bad)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructors_roundtrip_through_parse() {
        let id = Uuid::now_v7();
        for topic in [
            Topic::workspace_owner(id),
            Topic::workspace_updates_all(),
            Topic::provisioner_job_posted(),
            Topic::job_logs(id),
            Topic::agent_logs(id),
            Topic::agent_metadata(id),
            Topic::agent_metadata_batch(),
            Topic::notification(id),
            Topic::prebuild_reinit(id),
            Topic::coordination_wake(7),
            Topic::probe(),
        ] {
            let parsed = Topic::parse(topic.as_str()).expect("constructor output parses");
            assert_eq!(parsed, topic);
        }
    }

    #[test]
    fn prebuild_reinit_topics_are_workspace_scoped_and_require_one_uuid() {
        let workspace_a = Uuid::now_v7();
        let workspace_b = Uuid::now_v7();
        let topic_a = Topic::prebuild_reinit(workspace_a);
        assert_eq!(
            topic_a.as_str(),
            format!("prebuild_reinit:{workspace_a}")
        );
        assert_ne!(topic_a, Topic::prebuild_reinit(workspace_b));
        assert_eq!(
            Topic::parse("prebuild_reinit:not-a-uuid"),
            Err(TopicError::UnknownShape)
        );
        assert_eq!(
            Topic::parse(&format!("prebuild_reinit:{workspace_a}:extra")),
            Err(TopicError::UnknownShape)
        );
    }

    #[test]
    fn grammar_rejects_unsafe_channels() {
        assert_eq!(
            Topic::parse("workspace_owner;drop"),
            Err(TopicError::BadCharacter(';'))
        );
        assert_eq!(
            Topic::parse("WORKSPACE:all"),
            Err(TopicError::BadCharacter('W'))
        );
        assert_eq!(Topic::parse(""), Err(TopicError::BadLength));
        assert_eq!(
            Topic::parse(&"a".repeat(MAX_TOPIC_LEN + 1)),
            Err(TopicError::BadLength)
        );
        assert_eq!(
            Topic::parse("some_random_channel"),
            Err(TopicError::UnknownShape)
        );
    }

    #[test]
    fn uuid_segments_canonicalize_and_coordinate_shards_validate() {
        let upper = "workspace_owner:00000000-0000-4000-8000-000000000000";
        assert_eq!(Topic::parse(upper).expect("parses").as_str(), upper);
        assert!(Topic::parse("coordination:wake:42").is_ok());
        assert_eq!(
            Topic::parse("coordination:wake:abc"),
            Err(TopicError::UnknownShape)
        );
    }
}
