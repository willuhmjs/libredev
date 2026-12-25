//! Validated, additive Content Security Policy directives.
//!
//! The deployment baseline is owned by [`super::security_headers`]. This module
//! deliberately accepts only a small, additive grammar: one of `script-src`,
//! `frame-src`, `img-src`, or `connect-src`, followed by one or more absolute
//! network origins. It never accepts a complete replacement policy, CSP
//! keywords, wildcards, paths, queries, fragments, or userinfo.
//!
//! Composition is additive, not a string replacement API. Existing directive
//! names and source expressions are retained, including inline-script hashes
//! and `report-uri`. A missing target directive is an error rather than a new
//! directive that could override `default-src`. In particular, adding an origin
//! to a baseline containing `'none'` is rejected: CSP ignores `'none'` when
//! other sources are present, so appending would silently weaken the baseline.

use url::Url;

/// The response surface to which a policy is projected.
///
/// Workspace app responses are a separate trust boundary. The app proxy owns
/// their headers and bypasses the dashboard security-header chain, so additive
/// dashboard policy is deliberately not projected onto [`ResponseClass::App`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseClass {
    /// The LibreDev dashboard and API-owned pages.
    Dashboard,
    /// A proxied workspace application response.
    App,
    /// The embedded static web surface, including its inline-script hashes.
    Embed,
}

impl ResponseClass {
    /// Whether additive dashboard policy applies to this response class.
    #[must_use]
    pub const fn accepts_additions(self) -> bool {
        match self {
            Self::Dashboard | Self::Embed => true,
            Self::App => false,
        }
    }
}

/// The closed set of directives that may receive additional origins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DirectiveKind {
    /// External scripts.
    ScriptSrc,
    /// Nested browsing contexts.
    FrameSrc,
    /// Images.
    ImageSrc,
    /// Fetches, WebSocket connections, and other connections.
    ConnectSrc,
}

impl DirectiveKind {
    /// Canonical CSP spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ScriptSrc => "script-src",
            Self::FrameSrc => "frame-src",
            Self::ImageSrc => "img-src",
            Self::ConnectSrc => "connect-src",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        match name {
            "script-src" => Some(Self::ScriptSrc),
            "frame-src" => Some(Self::FrameSrc),
            "img-src" => Some(Self::ImageSrc),
            "connect-src" => Some(Self::ConnectSrc),
            _ => None,
        }
    }

    fn allows_scheme(self, scheme: &str) -> bool {
        match self {
            Self::ConnectSrc => matches!(scheme, "http" | "https" | "ws" | "wss"),
            Self::ScriptSrc | Self::FrameSrc | Self::ImageSrc => {
                matches!(scheme, "http" | "https")
            }
        }
    }
}

/// One validated additive directive and its normalized origins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdditiveDirective {
    kind: DirectiveKind,
    origins: Vec<String>,
}

impl AdditiveDirective {
    /// The directive kind.
    #[must_use]
    pub const fn kind(&self) -> DirectiveKind {
        self.kind
    }

    /// The canonical directive name.
    #[must_use]
    pub fn name(&self) -> &'static str {
        self.kind.as_str()
    }

    /// Normalized origins in first-seen order.
    #[must_use]
    pub fn origins(&self) -> &[String] {
        &self.origins
    }
}

/// A validated collection of additive CSP directives.
///
/// The fields are private so configuration and other callers cannot construct
/// an invalid policy after parsing. Repeated directives and origins are
/// coalesced in first-seen order, making repeated configuration idempotent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdditiveCspPolicy {
    directives: Vec<AdditiveDirective>,
}

/// Compatibility spelling for configuration lanes that call the setting an
/// additional policy rather than an additive policy.
pub type AdditionalCspPolicy = AdditiveCspPolicy;

/// Why an additive policy or its composition was rejected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CspError {
    /// An entry contained no directive.
    #[error("additional CSP directive at index {index} is empty")]
    EmptyDirective {
        /// Position in the configured entry list.
        index: usize,
    },
    /// An entry attempted to contain more than one directive.
    #[error("additional CSP directive at index {index} must contain one directive; semicolons are not allowed")]
    MultipleDirectives {
        /// Position in the configured entry list.
        index: usize,
    },
    /// A directive had no source expressions.
    #[error("additional CSP directive at index {index} has no origins")]
    MissingOrigins {
        /// Position in the configured entry list.
        index: usize,
    },
    /// A directive outside the closed additive set was supplied.
    #[error("unsupported additional CSP directive {directive:?} at index {index}; expected script-src, frame-src, img-src, or connect-src")]
    UnsupportedDirective {
        /// Position in the configured entry list.
        index: usize,
        /// Offending directive name.
        directive: String,
    },
    /// An origin was not a safe absolute network origin.
    #[error("invalid origin {origin:?} for {directive} at index {index}: {reason}")]
    InvalidOrigin {
        /// Position in the configured entry list.
        index: usize,
        /// Directive receiving the origin.
        directive: String,
        /// Offending configured origin.
        origin: String,
        /// Human-readable validation failure.
        reason: String,
    },
    /// The trusted baseline could not be parsed without ambiguity.
    #[error("baseline CSP directive at index {index} is malformed: {reason}")]
    InvalidBaseline {
        /// Position in the baseline directive list.
        index: usize,
        /// Human-readable validation failure.
        reason: String,
    },
    /// A baseline directive occurred more than once.
    #[error("baseline CSP contains duplicate {directive} directives")]
    DuplicateBaselineDirective {
        /// Duplicate directive name.
        directive: String,
    },
    /// An additive directive had no explicit baseline target.
    #[error("additional CSP directive {directive} is absent from the baseline; refusing to override fallback policy")]
    MissingBaselineDirective {
        /// Missing baseline directive name.
        directive: String,
    },
    /// Appending to `'none'` would disable the baseline restriction.
    #[error("additional CSP origins cannot replace baseline {directive} 'none'")]
    BaselineNone {
        /// Baseline directive containing `'none'`.
        directive: String,
    },
    /// A baseline source list already contains an unsafe or ambiguous source.
    #[error("additional CSP origins cannot be merged into unsafe baseline {directive}")]
    UnsafeBaseline {
        /// Baseline directive containing the unsafe source.
        directive: String,
    },
    /// The final policy could not be represented by an HTTP header.
    #[error("composed CSP could not be represented as a header")]
    InvalidHeader,
}

impl AdditiveCspPolicy {
    /// Parse and validate configuration entries.
    ///
    /// Each entry has the form `<directive> <origin> [<origin> ...]`. Origins
    /// are normalized to their scheme/host/port serialization. Only HTTP(S)
    /// origins are accepted for scripts, frames, and images; connections also
    /// accept WS(S). No keyword or wildcard source is accepted.
    ///
    /// # Errors
    ///
    /// Returns [`CspError`] for malformed entries, unsupported directives, or
    /// invalid origins. No partial policy is returned.
    pub fn new<I, S>(entries: I) -> Result<Self, CspError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut policy = Self::default();
        for (index, entry) in entries.into_iter().enumerate() {
            let directive = parse_directive(entry.as_ref(), index)?;
            if let Some(existing) = policy
                .directives
                .iter_mut()
                .find(|item| item.kind == directive.kind)
            {
                for origin in directive.origins {
                    if !existing.origins.contains(&origin) {
                        existing.origins.push(origin);
                    }
                }
            } else {
                policy.directives.push(directive);
            }
        }
        Ok(policy)
    }

    /// Parse one configuration entry.
    ///
    /// # Errors
    ///
    /// Returns the same validation errors as [`AdditiveCspPolicy::new`].
    pub fn parse(entry: &str) -> Result<Self, CspError> {
        Self::new([entry])
    }

    /// Validated directives in stable first-seen order.
    #[must_use]
    pub fn directives(&self) -> &[AdditiveDirective] {
        &self.directives
    }

    /// Whether no additions were configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.directives.is_empty()
    }

    /// Compose this policy into `baseline` for `response_class`.
    ///
    /// # Errors
    ///
    /// Returns [`CspError`] when the baseline is ambiguous or an addition would
    /// require replacing a baseline restriction.
    pub fn compose(
        &self,
        baseline: &str,
        response_class: ResponseClass,
    ) -> Result<String, CspError> {
        compose_csp(baseline, self, response_class)
    }
}

/// Compose validated additions into a baseline policy.
///
/// Empty additions, and all additions for [`ResponseClass::App`], return the
/// baseline string byte-for-byte. For dashboard and embedded responses, target
/// directives must already exist and their original source expressions are
/// retained. The output uses `; ` between directives; unrelated baseline source
/// expressions are not rewritten.
///
/// # Errors
///
/// Returns [`CspError`] for a malformed baseline, a missing target directive,
/// or an addition that would replace `'none'` or merge into an unsafe source
/// list. No partial composition is returned.
pub fn compose_csp(
    baseline: &str,
    additions: &AdditiveCspPolicy,
    response_class: ResponseClass,
) -> Result<String, CspError> {
    if additions.is_empty() || !response_class.accepts_additions() {
        return Ok(baseline.to_owned());
    }

    let mut directives = parse_baseline(baseline)?;
    for addition in &additions.directives {
        let target = directives
            .iter_mut()
            .find(|directive| directive.name.as_str() == addition.kind.as_str())
            .ok_or_else(|| CspError::MissingBaselineDirective {
                directive: addition.kind.as_str().to_owned(),
            })?;
        ensure_mergeable(target)?;
        for origin in &addition.origins {
            if !target
                .value
                .split_whitespace()
                .any(|existing| existing == origin.as_str())
            {
                target.value.push(' ');
                target.value.push_str(origin);
            }
        }
    }

    let mut composed = String::new();
    for (index, directive) in directives.iter().enumerate() {
        if index != 0 {
            composed.push_str("; ");
        }
        composed.push_str(&directive.name);
        composed.push(' ');
        composed.push_str(&directive.value);
    }
    if !composed.is_ascii() || composed.chars().any(char::is_control) {
        return Err(CspError::InvalidHeader);
    }
    Ok(composed)
}

#[derive(Clone, Debug)]
struct BaselineDirective {
    name: String,
    value: String,
}

fn parse_directive(entry: &str, index: usize) -> Result<AdditiveDirective, CspError> {
    if entry.trim().is_empty() {
        return Err(CspError::EmptyDirective { index });
    }
    if entry.contains(';') {
        return Err(CspError::MultipleDirectives { index });
    }
    if !entry.is_ascii() || entry.chars().any(char::is_control) {
        return Err(CspError::InvalidOrigin {
            index,
            directive: "unknown".to_owned(),
            origin: entry.to_owned(),
            reason: "directive entries must be printable ASCII".to_owned(),
        });
    }

    let mut parts = entry.split_whitespace();
    let name = parts.next().unwrap_or_default();
    let kind = DirectiveKind::parse(name).ok_or_else(|| {
        CspError::UnsupportedDirective {
            index,
            directive: name.to_owned(),
        }
    })?;
    let raw_origins: Vec<&str> = parts.collect();
    if raw_origins.is_empty() {
        return Err(CspError::MissingOrigins { index });
    }

    let mut origins = Vec::new();
    for raw in raw_origins {
        let origin = parse_origin(raw, kind, index)?;
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }
    Ok(AdditiveDirective { kind, origins })
}

fn parse_origin(
    raw: &str,
    kind: DirectiveKind,
    index: usize,
) -> Result<String, CspError> {
    let invalid = |reason: &str| CspError::InvalidOrigin {
        index,
        directive: kind.as_str().to_owned(),
        origin: raw.to_owned(),
        reason: reason.to_owned(),
    };
    if raw.is_empty()
        || !raw.is_ascii()
        || raw.chars().any(char::is_control)
        || raw.contains(';')
        || raw.contains('*')
        || raw.contains('\'')
        || raw.contains('\\')
        || raw.contains('@')
    {
        return Err(invalid(
            "expected an absolute network origin without wildcards, keywords, paths, or userinfo",
        ));
    }

    let url = Url::parse(raw).map_err(|_| invalid("not a valid absolute URL"))?;
    if !kind.allows_scheme(url.scheme()) {
        return Err(invalid("scheme is not allowed for this directive"));
    }
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(invalid("origin must have a host and no userinfo"));
    }
    if (url.path() != "/" && !url.path().is_empty())
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid("origin must not contain a path, query, or fragment"));
    }

    let origin = url.origin().ascii_serialization();
    if origin.is_empty() || origin == "null" {
        return Err(invalid("URL does not have a network origin"));
    }
    Ok(origin)
}

fn parse_baseline(baseline: &str) -> Result<Vec<BaselineDirective>, CspError> {
    let entries: Vec<&str> = baseline.split(';').collect();
    let mut directives: Vec<BaselineDirective> = Vec::new();
    for (index, raw) in entries.iter().enumerate() {
        let raw = raw.trim();
        if raw.is_empty() {
            if index + 1 == entries.len() {
                continue;
            }
            return Err(CspError::InvalidBaseline {
                index,
                reason: "empty directive".to_owned(),
            });
        }
        let name_end = raw.find(char::is_whitespace).unwrap_or(raw.len());
        let name = &raw[..name_end];
        let value = raw[name_end..].trim();
        if !valid_baseline_name(name) || value.is_empty() {
            return Err(CspError::InvalidBaseline {
                index,
                reason: "expected a directive name and source list".to_owned(),
            });
        }
        if value.chars().any(char::is_control) {
            return Err(CspError::InvalidBaseline {
                index,
                reason: "source list contains control characters".to_owned(),
            });
        }
        if directives
            .iter()
            .any(|directive| directive.name.as_str() == name)
        {
            return Err(CspError::DuplicateBaselineDirective {
                directive: name.to_owned(),
            });
        }
        directives.push(BaselineDirective {
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }
    if directives.is_empty() {
        return Err(CspError::InvalidBaseline {
            index: 0,
            reason: "baseline has no directives".to_owned(),
        });
    }
    Ok(directives)
}

fn valid_baseline_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn ensure_mergeable(directive: &BaselineDirective) -> Result<(), CspError> {
    let sources: Vec<&str> = directive.value.split_whitespace().collect();
    if sources.is_empty() {
        return Err(CspError::InvalidBaseline {
            index: 0,
            reason: format!("{} has an empty source list", directive.name),
        });
    }
    if sources.contains(&"'none'") {
        return Err(CspError::BaselineNone {
            directive: directive.name.clone(),
        });
    }
    if sources.iter().any(|source| {
        matches!(
            *source,
            "*" | "'unsafe-inline'" | "'unsafe-eval'" | "'unsafe-hashes'" | "'strict-dynamic'"
        )
    }) {
        return Err(CspError::UnsafeBaseline {
            directive: directive.name.clone(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::security_headers::CSP;

    fn policy(entries: &[&str]) -> AdditiveCspPolicy {
        AdditiveCspPolicy::new(entries.iter().copied()).expect("valid additive policy")
    }

    fn directive<'a>(policy: &'a str, name: &str) -> &'a str {
        policy
            .split(';')
            .map(str::trim)
            .find_map(|entry| {
                let (candidate, value) = entry.split_once(' ')?;
                (candidate == name).then_some(value)
            })
            .unwrap_or_else(|| panic!("missing directive {name}"))
    }

    #[test]
    fn script_frame_image_and_connect_origins_are_additive() {
        let frame_baseline = CSP.replace("frame-src 'none'", "frame-src 'self'");
        let additions = policy(&[
            "script-src https://scripts.example.com",
            "frame-src https://apps.example.com",
            "img-src https://images.example.com",
            "connect-src https://api.example.com wss://api.example.com",
        ]);
        let composed = additions
            .compose(&frame_baseline, ResponseClass::Dashboard)
            .expect("additions compose");

        assert_eq!(
            directive(&composed, "script-src"),
            "'self' https://scripts.example.com"
        );
        assert_eq!(
            directive(&composed, "frame-src"),
            "'self' https://apps.example.com"
        );
        assert_eq!(
            directive(&composed, "img-src"),
            "'self' data: https://images.example.com"
        );
        assert_eq!(
            directive(&composed, "connect-src"),
            "'self' https://api.example.com wss://api.example.com"
        );
        assert_eq!(
            directive(&composed, "report-uri"),
            "/api/v1/csp-report"
        );
    }

    #[test]
    fn multiple_entries_and_origins_are_deduplicated_in_order() {
        let additions = policy(&[
            "script-src https://one.example.com https://two.example.com",
            "script-src https://two.example.com https://three.example.com",
        ]);
        assert_eq!(additions.directives().len(), 1);
        let expected = vec![
            "https://one.example.com".to_owned(),
            "https://two.example.com".to_owned(),
            "https://three.example.com".to_owned(),
        ];
        assert_eq!(additions.directives()[0].origins(), expected.as_slice());
        let composed = additions
            .compose(CSP, ResponseClass::Dashboard)
            .expect("additions compose");
        assert_eq!(
            directive(&composed, "script-src"),
            "'self' https://one.example.com https://two.example.com https://three.example.com"
        );
    }

    #[test]
    fn malformed_directives_and_origins_are_rejected() {
        let invalid = [
            "",
            "script-src",
            "script-src ;",
            "script-src https://one.example.com; report-uri /elsewhere",
            "default-src https://example.com",
            "report-uri /elsewhere",
            "style-src 'unsafe-inline'",
            "script-src 'unsafe-inline'",
            "script-src 'none'",
            "script-src *",
            "script-src not-a-url",
            "script-src https://",
            "script-src https://user:pass@example.com",
            "script-src https://example.com/path",
            "script-src https://example.com?query=1",
            "script-src https://example.com#fragment",
            "script-src https://*.example.com",
            "script-src wss://example.com",
            "connect-src ftp://example.com",
        ];
        for entry in invalid {
            assert!(
                AdditiveCspPolicy::new([entry]).is_err(),
                "invalid entry was accepted: {entry:?}"
            );
        }
    }

    #[test]
    fn response_class_scoping_leaves_app_policy_untouched() {
        let baseline = "default-src 'self'; script-src 'self'; frame-src 'self'; img-src 'self'; connect-src 'self'; report-uri /report";
        let additions = policy(&["script-src https://scripts.example.com"]);
        assert_eq!(
            additions
                .compose(baseline, ResponseClass::App)
                .expect("app policy is independent"),
            baseline
        );
        for class in [ResponseClass::Dashboard, ResponseClass::Embed] {
            let composed = additions.compose(baseline, class).expect("additive class");
            assert!(composed.contains("script-src 'self' https://scripts.example.com"));
            assert!(composed.contains("report-uri /report"));
        }
    }

    #[test]
    fn empty_additions_preserve_default_and_embedded_bytes() {
        let embedded = CSP
            .replace("style-src 'self';", "style-src 'self' 'unsafe-inline';")
            .replace(
                "script-src 'self';",
                "script-src 'self' 'sha256-abc123=';",
            );
        let cases: [(&str, ResponseClass); 2] = [
            (CSP, ResponseClass::Dashboard),
            (embedded.as_str(), ResponseClass::Embed),
        ];
        for (baseline, class) in cases {
            let composed = compose_csp(baseline, &AdditiveCspPolicy::default(), class)
                .expect("empty additions are infallible");
            assert_eq!(composed.as_str(), baseline);
        }
    }

    #[test]
    fn report_uri_inline_hashes_and_style_policy_survive_composition() {
        let baseline = CSP
            .replace("style-src 'self';", "style-src 'self' 'unsafe-inline';")
            .replace(
                "script-src 'self';",
                "script-src 'self' 'sha256-abc123=';",
            );
        let additions = policy(&["script-src https://scripts.example.com"]);
        let composed = additions
            .compose(&baseline, ResponseClass::Embed)
            .expect("embedded additions compose");
        assert!(composed.contains("script-src 'self' 'sha256-abc123=' https://scripts.example.com"));
        assert!(composed.contains("style-src 'self' 'unsafe-inline'"));
        assert!(composed.contains("report-uri /api/v1/csp-report"));
    }

    #[test]
    fn additive_input_cannot_silently_weaken_baseline_policy() {
        for entry in [
            "script-src 'none'",
            "script-src *",
            "script-src 'unsafe-inline'",
            "script-src 'unsafe-eval'",
            "default-src *",
            "report-uri https://reports.example.com",
        ] {
            assert!(AdditiveCspPolicy::new([entry]).is_err(), "accepted {entry}");
        }

        // 'none' is not just another source token: appending would make CSP
        // ignore it. The default frame policy therefore rejects additions.
        let frame = policy(&["frame-src https://apps.example.com"]);
        assert!(matches!(
            compose_csp(CSP, &frame, ResponseClass::Dashboard),
            Err(CspError::BaselineNone { .. })
        ));

        // A target missing from the baseline is rejected rather than becoming
        // a new directive that could override default-src.
        let missing = "default-src 'self'; script-src 'self'";
        let image = policy(&["img-src https://images.example.com"]);
        assert!(matches!(
            compose_csp(missing, &image, ResponseClass::Dashboard),
            Err(CspError::MissingBaselineDirective { .. })
        ));

        let unsafe_baseline = "script-src 'self' 'unsafe-inline'; img-src 'self'; connect-src 'self'; frame-src 'self'";
        let script = policy(&["script-src https://scripts.example.com"]);
        assert!(matches!(
            compose_csp(unsafe_baseline, &script, ResponseClass::Dashboard),
            Err(CspError::UnsafeBaseline { .. })
        ));
    }
}
