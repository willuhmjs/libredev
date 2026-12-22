//! Serde helpers for the spec-16 section 2.1 serialization conventions:
//! durations are i64 milliseconds under `_ms`-suffixed fields, timestamps are
//! RFC 3339 UTC.

/// Serialize/deserialize a [`std::time::Duration`] as i64 milliseconds.
///
/// Use as `#[serde(with = "libredev_common::serde_util::duration_ms")]`.
pub mod duration_ms {
    use serde::{Deserialize as _, Deserializer, Serializer, de};

    /// Write the duration as whole milliseconds.
    ///
    /// # Errors
    ///
    /// Propagates serializer errors; durations above `i64::MAX` milliseconds
    /// are reported as a serialization error.
    pub fn serialize<S: Serializer>(
        value: &std::time::Duration,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let ms = i64::try_from(value.as_millis())
            .map_err(|_| serde::ser::Error::custom("duration exceeds i64 milliseconds"))?;
        serializer.serialize_i64(ms)
    }

    /// Read whole milliseconds back into a duration.
    ///
    /// # Errors
    ///
    /// Fails on non-integer or negative input.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<std::time::Duration, D::Error> {
        let ms = i64::deserialize(deserializer)?;
        u64::try_from(ms)
            .map(std::time::Duration::from_millis)
            .map_err(|_| de::Error::custom("duration must be non-negative"))
    }
}

/// Optional-duration variant of [`duration_ms`]: `null` stays `null`.
pub mod duration_ms_option {
    use serde::{Deserialize as _, Deserializer, Serializer, de};

    /// Write `Some(d)` as millis, `None` as null.
    ///
    /// # Errors
    ///
    /// Fails if the duration exceeds `i64` milliseconds or the serializer errors.
    pub fn serialize<S: Serializer>(
        value: &Option<std::time::Duration>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(d) => {
                let ms = i64::try_from(d.as_millis())
                    .map_err(|_| serde::ser::Error::custom("duration exceeds i64 milliseconds"))?;
                serializer.serialize_some(&ms)
            }
            None => serializer.serialize_none(),
        }
    }

    /// Read millis or null.
    ///
    /// # Errors
    ///
    /// Propagates [`super::duration_ms::deserialize`] errors.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<std::time::Duration>, D::Error> {
        Option::<i64>::deserialize(deserializer).map(|ms| {
            ms.map(|ms| {
                u64::try_from(ms)
                    .map(std::time::Duration::from_millis)
                    .map_err(de::Error::custom)
            })
            .transpose()
        })?
    }
}

/// RFC 3339 UTC timestamps (the chrono default, made explicit so the wire
/// format survives a chrono upgrade).
pub mod ts_rfc3339 {
    use chrono::{DateTime, SecondsFormat, Utc};
    use serde::{Deserialize, Deserializer, Serializer, de};

    /// Serialize an instant as an RFC 3339 UTC string.
    ///
    /// # Errors
    ///
    /// Propagates serializer errors.
    pub fn serialize<S: Serializer>(
        value: &DateTime<Utc>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_rfc3339_opts(SecondsFormat::AutoSi, true))
    }

    /// Parse an RFC 3339 timestamp into UTC.
    ///
    /// # Errors
    ///
    /// Fails on text that is not a valid RFC 3339 timestamp.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<DateTime<Utc>, D::Error> {
        let text = String::deserialize(deserializer)?;
        DateTime::parse_from_rfc3339(&text)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(de::Error::custom)
    }
}

/// Optional-timestamp variant of [`ts_rfc3339`].
pub mod ts_rfc3339_option {
    use chrono::{DateTime, Utc};
    use serde::{Deserialize, Deserializer, Serializer, de};

    /// Serialize `Some(ts)` via [`super::ts_rfc3339::serialize`], `None` as null.
    ///
    /// # Errors
    ///
    /// Propagates serializer errors.
    pub fn serialize<S: Serializer>(
        value: &Option<DateTime<Utc>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(ts) => super::ts_rfc3339::serialize(ts, serializer),
            None => serializer.serialize_none(),
        }
    }

    /// Parse a timestamp or null.
    ///
    /// # Errors
    ///
    /// Propagates [`super::ts_rfc3339::deserialize`] errors.
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<DateTime<Utc>>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| {
                chrono::DateTime::parse_from_rfc3339(&text)
                    .map(|dt| dt.with_timezone(&Utc))
                    .map_err(de::Error::custom)
            })
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use std::time::Duration;

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    struct Payload {
        #[serde(with = "duration_ms")]
        ttl_ms: Duration,
        #[serde(with = "duration_ms_option")]
        timeout_ms: Option<Duration>,
    }

    #[test]
    fn durations_are_i64_millis() {
        let p = Payload {
            ttl_ms: Duration::from_millis(1_500),
            timeout_ms: Some(Duration::from_secs(2)),
        };
        assert_eq!(
            serde_json::to_string(&p).unwrap(),
            r#"{"ttl_ms":1500,"timeout_ms":2000}"#
        );
        let back: Payload = serde_json::from_str(r#"{"ttl_ms":1500,"timeout_ms":2000}"#).unwrap();
        assert_eq!(back, p);
        let none: Payload = serde_json::from_str(r#"{"ttl_ms":0,"timeout_ms":null}"#).unwrap();
        assert_eq!(none.timeout_ms, None);
        assert!(serde_json::from_str::<Payload>(r#"{"ttl_ms":-5,"timeout_ms":null}"#).is_err());
    }

    #[test]
    fn timestamps_are_rfc3339_utc() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct Stamp {
            #[serde(with = "ts_rfc3339")]
            created_at: chrono::DateTime<Utc>,
            #[serde(with = "ts_rfc3339_option")]
            deleted_at: Option<chrono::DateTime<Utc>>,
        }
        let ts = DateTime::parse_from_rfc3339("2026-12-18T09:30:00.123456Z")
            .unwrap()
            .with_timezone(&Utc);
        let s = Stamp {
            created_at: ts,
            deleted_at: None,
        };
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(
            json,
            r#"{"created_at":"2026-12-18T09:30:00.123456Z","deleted_at":null}"#
        );
        let back: Stamp = serde_json::from_str(&json).unwrap();
        assert_eq!(back, s);
        assert!(
            serde_json::from_str::<Stamp>(r#"{"created_at":"nope","deleted_at":null}"#).is_err()
        );
    }
}
