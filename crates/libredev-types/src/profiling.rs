//! Authenticated runtime profile collection (`GET /debug/profile*`).
//!
//! Wire contract for the operator debug profiler: an explicit profile
//! allowlist (no Go-style `expvar`/`cmdline` surface is reproduced), a
//! duration window shared by server, SDK, and CLI (default 10 s, maximum
//! 60 s), and a hard archive-size ceiling. The collect response is raw
//! archive bytes (`application/octet-stream` unless the backend declares
//! its own type), so the bytes themselves never appear in a JSON DTO; the
//! DTOs here carry the request options and the catalog that describes the
//! limits.

use crate::wire_enum;
use serde::{Deserialize, Serialize};

wire_enum! {
    /// Allow-listed profile kinds.
    ///
    /// Collected runtime profiles. The wire values are the path segments of
    /// `GET /debug/profile/{profile}`; only the [`ProfileKind::ALLOWED`] set is
    /// ever served, and Go-specific pprof families (`goroutine`, `block`,
    /// `mutex`, `threadcreate`, `trace`, `expvar`, `cmdline`) deliberately have
    /// no wire value here — a request naming one answers `404`, not a shim.
    ProfileKind { Cpu, Wall, Heap, Alloc }
}

impl ProfileKind {
    /// The complete allow-list, in catalog order. Kinds outside this list
    /// (including the `unknown` decode fallback) are never served.
    pub const ALLOWED: [Self; 4] = [Self::Cpu, Self::Wall, Self::Heap, Self::Alloc];

    /// Decode a wire/path value; anything unknown — newer than this build
    /// or simply outside the allow-list — decodes to `None`, never to the
    /// [`ProfileKind::Unknown`] fallback.
    #[must_use]
    pub fn from_wire(value: &str) -> Option<Self> {
        let parsed: Self = serde_json::from_value(serde_json::Value::String(value.to_owned()))
            .unwrap_or(Self::Unknown);
        (parsed != Self::Unknown).then_some(parsed)
    }

    /// The wire/path value of a known kind (`None` for the fallback).
    #[must_use]
    pub fn wire_name(self) -> Option<&'static str> {
        match self {
            Self::Cpu => Some("cpu"),
            Self::Wall => Some("wall"),
            Self::Heap => Some("heap"),
            Self::Alloc => Some("alloc"),
            Self::Unknown => None,
        }
    }

    /// Whether a timed collection applies to this kind. `heap` and `alloc`
    /// are point-in-time snapshots; a duration on them is a client error,
    /// not a silently ignored parameter.
    #[must_use]
    pub const fn supports_duration(self) -> bool {
        matches!(self, Self::Cpu | Self::Wall)
    }

    /// One-line catalog description (display text, not a wire contract).
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Cpu => "on-CPU stack sampling over the requested duration",
            Self::Wall => "wall-clock stack sampling over the requested duration",
            Self::Heap => "live heap allocation snapshot (instantaneous)",
            Self::Alloc => "cumulative allocation snapshot (instantaneous)",
            Self::Unknown => "unknown profile kind (never served)",
        }
    }
}

/// Sampling window applied when a timed collect omits `duration_ms`
/// (10 seconds, matching the CLI and SDK defaults).
pub const DEFAULT_PROFILE_DURATION_MS: i64 = 10_000;

/// Hard ceiling on any requested sampling window (60 seconds). Larger
/// requests answer a validation envelope before collection starts.
pub const MAX_PROFILE_DURATION_MS: i64 = 60_000;

/// Hard ceiling on a served archive (32 MiB). An adapter whose backend
/// produces more refuses the result (`413`) instead of truncating or
/// streaming it: a partial profile archive is unparseable and a truncated
/// success would lie about the bytes.
pub const MAX_PROFILE_ARCHIVE_BYTES: i64 = 32 * 1024 * 1024;

/// Request options for one collect. `None` duration means "server
/// default" for timed kinds and is invalid data for snapshot kinds only
/// when the client set it explicitly (absent is the natural form).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ProfileCollectionOptions {
    /// Sampling window in milliseconds (spec 16 duration convention:
    /// integer millis with the `_ms` suffix). Timed kinds only; absent
    /// means [`DEFAULT_PROFILE_DURATION_MS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<i64>,
}

impl ProfileCollectionOptions {
    /// Server-default options (no explicit duration).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Request an explicit sampling window in milliseconds.
    #[must_use]
    pub fn with_duration_ms(mut self, duration_ms: i64) -> Self {
        self.duration_ms = Some(duration_ms);
        self
    }

    /// The effective window for a timed kind: the explicit value when set,
    /// the default otherwise. Bounds checking stays with the server (and
    /// [`crate::ProfileCatalog`] advertises them); this resolves `None`.
    #[must_use]
    pub fn resolved_duration_ms(&self) -> i64 {
        self.duration_ms.unwrap_or(DEFAULT_PROFILE_DURATION_MS)
    }
}

/// One allow-listed profile as advertised by the catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ProfileDescriptor {
    pub kind: ProfileKind,
    /// Display description; reworded freely across builds.
    pub description: String,
    pub supports_duration: bool,
}

/// `GET /debug/profile` response: the effective allow-list, the duration
/// window, the archive ceiling, and whether a backend is compiled in.
/// `profiler_enabled = false` means every collect on this deployment
/// answers `503 UNAVAILABLE` — the catalog never pretends otherwise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ProfileCatalog {
    pub profiler_enabled: bool,
    pub profiles: Vec<ProfileDescriptor>,
    pub default_duration_ms: i64,
    pub max_duration_ms: i64,
    pub max_archive_bytes: i64,
}

/// The download name an archive is offered under (`Content-Disposition`).
/// Stable per kind so scripted callers can predict it.
#[must_use]
pub fn profile_archive_filename(kind: ProfileKind) -> String {
    let name = kind.wire_name().unwrap_or("unknown");
    format!("libredev-{name}-profile.bin")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn path_values_are_the_allowlist_and_nothing_else() {
        for kind in ProfileKind::ALLOWED {
            let wire = kind.wire_name().expect("allowed kinds carry a wire name");
            assert_eq!(ProfileKind::from_wire(wire), Some(kind));
        }
        // Go-pprof families, casing, and newer values all decode to `None`.
        for rejected in [
            "goroutine",
            "block",
            "mutex",
            "threadcreate",
            "trace",
            "expvar",
            "cmdline",
            "CPU",
            "Cpu",
            "",
            "heap;rm",
            "somewhere_new",
        ] {
            assert_eq!(
                ProfileKind::from_wire(rejected),
                None,
                "{rejected:?} must never resolve to a served profile"
            );
        }
        assert_eq!(ProfileKind::Unknown.wire_name(), None);
    }

    #[test]
    fn only_timed_kinds_accept_a_duration() {
        assert!(ProfileKind::Cpu.supports_duration());
        assert!(ProfileKind::Wall.supports_duration());
        assert!(!ProfileKind::Heap.supports_duration());
        assert!(!ProfileKind::Alloc.supports_duration());
    }

    #[test]
    fn options_skip_absent_duration_and_resolve_the_default() {
        let defaults = ProfileCollectionOptions::new();
        assert_eq!(
            serde_json::to_value(&defaults).expect("serialize"),
            json!({})
        );
        assert_eq!(
            defaults.resolved_duration_ms(),
            DEFAULT_PROFILE_DURATION_MS
        );
        let explicit = ProfileCollectionOptions::new().with_duration_ms(15_000);
        assert_eq!(
            serde_json::to_value(&explicit).expect("serialize"),
            json!({"duration_ms": 15_000})
        );
        assert_eq!(explicit.resolved_duration_ms(), 15_000);
    }

    #[test]
    fn duration_window_and_ceiling_are_the_documented_numbers() {
        assert_eq!(DEFAULT_PROFILE_DURATION_MS, 10_000);
        assert_eq!(MAX_PROFILE_DURATION_MS, 60_000);
        assert_eq!(MAX_PROFILE_ARCHIVE_BYTES, 33_554_432);
        assert!(DEFAULT_PROFILE_DURATION_MS <= MAX_PROFILE_DURATION_MS);
    }

    #[test]
    fn catalog_roundtrips_snake_case_kinds_and_limit_fields() {
        let catalog = ProfileCatalog {
            profiler_enabled: true,
            profiles: ProfileKind::ALLOWED
                .iter()
                .map(|kind| ProfileDescriptor {
                    kind: *kind,
                    description: kind.description().to_owned(),
                    supports_duration: kind.supports_duration(),
                })
                .collect(),
            default_duration_ms: DEFAULT_PROFILE_DURATION_MS,
            max_duration_ms: MAX_PROFILE_DURATION_MS,
            max_archive_bytes: MAX_PROFILE_ARCHIVE_BYTES,
        };
        let encoded = serde_json::to_value(&catalog).expect("serialize catalog");
        assert_eq!(encoded["profiles"][0]["kind"], json!("cpu"));
        assert_eq!(encoded["profiles"][3]["kind"], json!("alloc"));
        assert_eq!(encoded["profiles"][2]["supports_duration"], json!(false));
        let decoded: ProfileCatalog = serde_json::from_value(encoded).expect("decode catalog");
        assert_eq!(decoded, catalog);
    }

    #[test]
    fn archive_filenames_are_stable_per_kind() {
        assert_eq!(
            profile_archive_filename(ProfileKind::Cpu),
            "libredev-cpu-profile.bin"
        );
        assert_eq!(
            profile_archive_filename(ProfileKind::Heap),
            "libredev-heap-profile.bin"
        );
    }
}
