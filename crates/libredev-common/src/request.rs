//! Request correlation ids and the standard header names.
//!
//! Every response carries `X-Libredev-Request-Id` with a `UUIDv7` string; the
//! same string is echoed in error envelopes and request logs (spec 17
//! section 2.1).

use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

/// Header carrying the request id on every response (and accepted on requests).
pub const REQUEST_ID_HEADER: &str = "X-Libredev-Request-Id";
/// Header carrying the W3C trace id when tracing is enabled (spec 17 section 2.4).
pub const TRACE_ID_HEADER: &str = "X-Trace-ID";
/// Header carrying the span id when tracing is enabled (spec 17 section 2.4).
pub const SPAN_ID_HEADER: &str = "X-Span-ID";

/// A request id: a `UUIDv7` string generated at the edge of the system.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RequestId(String);

impl RequestId {
    /// Mint a fresh request id (lowercase hyphenated `UUIDv7`).
    #[must_use]
    pub fn generate() -> Self {
        Self(Uuid::now_v7().to_string())
    }

    /// Wrap text already known to be a valid request id.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// The string form (also the header value).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for RequestId {
    fn default() -> Self {
        Self::generate()
    }
}

impl std::fmt::Display for RequestId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<Uuid> for RequestId {
    fn from(uuid: Uuid) -> Self {
        Self(uuid.to_string())
    }
}

impl AsRef<str> for RequestId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Failure parsing a request id: must be a valid UUID.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid request id {0:?}")]
pub struct RequestIdParseError(pub String);

impl FromStr for RequestId {
    type Err = RequestIdParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if Uuid::parse_str(s.trim()).is_ok() {
            Ok(Self(s.trim().to_owned()))
        } else {
            Err(RequestIdParseError(s.to_owned()))
        }
    }
}

impl Serialize for RequestId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for RequestId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_str(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_ids_are_uuidv7_strings() {
        let id = RequestId::generate();
        let uuid = Uuid::parse_str(id.as_str()).unwrap();
        assert_eq!(uuid.get_version_num(), 7);
        assert_eq!(id.to_string(), id.as_str());
        let back: RequestId = id.as_str().parse().unwrap();
        assert_eq!(back, id);
    }

    #[test]
    fn parse_rejects_non_uuids() {
        assert!("".parse::<RequestId>().is_err());
        assert!("trace-1".parse::<RequestId>().is_err());
        assert!(
            "019a5f3e-7d2c-7abc-9def-0123456789ab"
                .parse::<RequestId>()
                .is_ok()
        );
    }

    #[test]
    fn serde_requires_uuid_text() {
        let id: RequestId =
            serde_json::from_str("\"019a5f3e-7d2c-7abc-9def-0123456789ab\"").unwrap();
        assert_eq!(
            serde_json::to_string(&id).unwrap(),
            "\"019a5f3e-7d2c-7abc-9def-0123456789ab\""
        );
        assert!(serde_json::from_str::<RequestId>("\"nope\"").is_err());
    }

    #[test]
    fn header_names_match_contract() {
        assert_eq!(REQUEST_ID_HEADER, "X-Libredev-Request-Id");
        assert_eq!(TRACE_ID_HEADER, "X-Trace-ID");
        assert_eq!(SPAN_ID_HEADER, "X-Span-ID");
    }
}
