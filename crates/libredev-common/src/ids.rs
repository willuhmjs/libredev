//! Typed entity identifiers: a newtype over `UUIDv7`.
//!
//! The server always assigns ids (`Id::new`, `UUIDv7`, time-ordered); clients
//! never supply them. On the wire ids are lowercase hyphenated UUID strings
//! (spec 16 section 2.1).

use std::{fmt, marker::PhantomData, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

/// Identifier for an entity of type `T`.
///
/// `T` is a zero-sized marker (e.g. `struct Workspace;`), so `Id<Workspace>`
/// and `Id<User>` are distinct types at zero runtime cost.
pub struct Id<T> {
    uuid: Uuid,
    _marker: PhantomData<T>,
}

impl<T> Id<T> {
    /// Generate a fresh time-ordered (v7) identifier.
    #[must_use]
    pub fn new() -> Self {
        Self::from_uuid(Uuid::now_v7())
    }

    /// Wrap an already-generated UUID (e.g. read from Postgres).
    #[must_use]
    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self {
            uuid,
            _marker: PhantomData,
        }
    }

    /// The inner UUID.
    #[must_use]
    pub const fn as_uuid(self) -> Uuid {
        self.uuid
    }

    /// The inner UUID, consuming the id.
    #[must_use]
    pub const fn into_uuid(self) -> Uuid {
        self.uuid
    }

    /// The all-zeros id. Useful as a "none" sentinel in APIs that need one.
    #[must_use]
    pub const fn nil() -> Self {
        Self::from_uuid(Uuid::nil())
    }

    /// Whether this is the all-zeros id.
    #[must_use]
    pub fn is_nil(self) -> bool {
        self.uuid.is_nil()
    }

    /// Whether the underlying UUID carries version 7.
    #[must_use]
    pub fn is_v7(self) -> bool {
        self.uuid.get_version_num() == 7
    }
}

impl<T> Clone for Id<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Id<T> {}

impl<T> Default for Id<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> PartialEq for Id<T> {
    fn eq(&self, other: &Self) -> bool {
        self.uuid == other.uuid
    }
}

impl<T> Eq for Id<T> {}

impl<T> PartialOrd for Id<T> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<T> Ord for Id<T> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.uuid.cmp(&other.uuid)
    }
}

impl<T> std::hash::Hash for Id<T> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.uuid.hash(state);
    }
}

impl<T> fmt::Display for Id<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.uuid.fmt(f)
    }
}

impl<T> fmt::Debug for Id<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Id({})", self.uuid)
    }
}

/// Failure parsing a string into an [`Id`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid id {input:?}: {reason}")]
pub struct ParseError {
    /// The text that failed to parse.
    pub input: String,
    /// Why parsing failed.
    pub reason: String,
}

impl<T> FromStr for Id<T> {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s.trim())
            .map(Self::from_uuid)
            .map_err(|e| ParseError {
                input: s.to_owned(),
                reason: e.to_string(),
            })
    }
}

impl<T> TryFrom<&str> for Id<T> {
    type Error = ParseError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl<T> From<Uuid> for Id<T> {
    fn from(uuid: Uuid) -> Self {
        Self::from_uuid(uuid)
    }
}

impl<T> From<Id<T>> for Uuid {
    fn from(id: Id<T>) -> Self {
        id.into_uuid()
    }
}

impl<T> Serialize for Id<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.uuid.serialize(serializer)
    }
}

impl<'de, T> Deserialize<'de> for Id<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Uuid::deserialize(deserializer).map(Self::from_uuid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Workspace;
    struct User;

    #[test]
    fn new_ids_are_v7_and_ordered() {
        let a = Id::<Workspace>::new();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let b = Id::<Workspace>::new();
        assert!(a.is_v7());
        assert!(a < b, "v7 ids must be time-ordered");
        assert!(!a.is_nil());
        assert!(Id::<Workspace>::nil().is_nil());
    }

    #[test]
    fn parse_roundtrip() {
        let id = Id::<Workspace>::new();
        let text = id.to_string();
        assert_eq!(text, text.to_lowercase());
        let parsed: Id<Workspace> = text.parse().unwrap();
        assert_eq!(parsed, id);
        assert_eq!(Id::<Workspace>::try_from(text.as_str()).unwrap(), id);
    }

    #[test]
    fn parse_rejects_garbage() {
        for bad in [
            "",
            "not-a-uuid",
            "019a",
            "00000000-0000-0000-0000-00000000000g",
        ] {
            let err = bad.parse::<Id<Workspace>>().unwrap_err();
            assert_eq!(err.input, bad);
        }
    }

    #[test]
    fn serde_is_lowercase_uuid_string() {
        let id = Id::<Workspace>::from_uuid(
            Uuid::parse_str("019a5f3e-7d2c-7abc-9def-0123456789ab").unwrap(),
        );
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "\"019a5f3e-7d2c-7abc-9def-0123456789ab\"");
        let back: Id<Workspace> = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);
    }

    #[test]
    fn distinct_marker_types_do_not_confuse_derives() {
        let a = Id::<Workspace>::new();
        let b: Id<User> = Id::from_uuid(a.as_uuid());
        assert_eq!(a.as_uuid(), b.as_uuid());
    }
}
