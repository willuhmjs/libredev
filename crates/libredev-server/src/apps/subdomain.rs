//! The wildcard-domain subdomain grammar (spec 22 §3.7, spec 26 U1).
//!
//! Apps are reached at `*.{wildcard_domain}`. The leftmost label of the
//! host carries the app reference; everything to its right is the
//! (opaque) wildcard suffix. The grammar has two shapes:
//!
//! ```text
//! {app-slug}--{workspace-name}--{owner-username}
//! {port-number}{s?}--{agent-name}--{workspace-name}--{owner-username}
//! ```
//!
//! The optional `s` suffix on the port label selects an HTTPS upstream (the
//! proxy dials the port with TLS). The port number itself never carries the
//! suffix.
//!
//! A fifth shape (`{app-slug}--{port}--{agent}--{workspace}--{owner}`) is
//! reserved for app previews (spec 26 U3): this parser deliberately rejects
//! it rather than silently resolving it, so a preview host can never be
//! mistaken for a plain app host.
//!
//! Labels are matched case-insensitively and preserved verbatim: workspace
//! and owner names may legally contain uppercase (spec 01 usernames allow
//! `[a-zA-Z0-9]`), and every consumer compares them case-insensitively at
//! the database boundary, so the parser must not invent a lowercasing rule.
//! A leading digit on the leftmost label distinguishes the port shape from
//! the slug shape without any lookup: slugs are lowercase kebab-case and can
//! never start with a digit.

use serde::{Deserialize, Serialize};

/// An app reference decoded from one wildcard-domain host.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AppTarget {
    /// Slug-registered app, addressed by its `{slug}--{workspace}--{owner}`
    /// host (the registered app slug).
    SubdomainApp {
        /// App slug label (lowercase kebab-case, enforced at registration).
        slug: String,
    },
    /// `{port}--{agent}--{workspace}--{owner}`: the app is the agent's
    /// service on `port`; the proxy dials the agent socket. The `s` suffix
    /// of the wire label is carried separately as `https_upstream`.
    Port {
        /// The exposed port as it appears in the label.
        port: u16,
        /// Agent name inside the workspace's latest build.
        agent_name: String,
    },
}

impl AppTarget {
    /// The port to dial on the agent, when the target names one. Slug apps
    /// dial the port parsed from the registered app URL, which only the
    /// app row knows; the caller supplies it.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        match self {
            Self::SubdomainApp { .. } => None,
            Self::Port { port, .. } => Some(*port),
        }
    }
}

/// A parsed wildcard-domain app host: the [`AppTarget`] plus the owner and
/// workspace labels the token checks bind against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAppHost {
    /// What is being opened.
    pub target: AppTarget,
    /// Whether the wire label carried the `s` (HTTPS upstream) suffix. Only
    /// meaningful for the port shape.
    pub https_upstream: bool,
    /// Workspace label.
    pub workspace: String,
    /// Owner label.
    pub owner: String,
}

/// True when `label` is `{digits}{s?}` with a parseable, nonzero port
/// number. The `s` suffix (HTTPS upstream) is stripped before the numeric
/// parse, so the port the proxy dials never carries it.
fn parse_port_label(label: &str) -> Option<(u16, bool)> {
    let (digits, https) = match label.strip_suffix('s') {
        Some(rest) if !rest.is_empty() => (rest, true),
        _ => (label, false),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u32 = digits.parse().ok()?;
    u16::try_from(port)
        .ok()
        .filter(|p| *p > 0)
        .map(|p| (p, https))
}

/// True when `label` is a valid slug/identifier label: `[a-zA-Z0-9-]+` with
/// at least one non-hyphen character so separator-only labels never parse.
fn is_label(label: &str) -> bool {
    !label.is_empty()
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && label.bytes().any(|b| b != b'-')
}

/// Parses the leftmost label of a wildcard-domain host into an
/// [`ParsedAppHost`].
///
/// `host` is the authority as the proxy saw it (no port suffix, no scheme);
/// callers pass the name after stripping any explicit `:port`. The wildcard
/// suffix to the right of the first `.` is not validated against the
/// configured `wildcard_domain`: the proxy reached this code precisely
/// because the host is inside the wildcard zone, and binding the suffix
/// here would make the pure parser depend on configuration it cannot see.
///
/// Returns `None` when the leftmost label is not a well-formed app
/// reference (too few or too many parts, an unparseable port, an empty or
/// malformed label, a reserved preview shape, or a host with no dots).
#[must_use]
pub fn parse_app_host(host: &str) -> Option<ParsedAppHost> {
    // The app label is the leftmost label; a host without a dot cannot be
    // inside a wildcard zone at all, and an empty suffix is malformed.
    let (label, suffix) = host.split_once('.')?;
    if suffix.is_empty() {
        return None;
    }
    let parts: Vec<&str> = label.split("--").collect();
    match parts.len() {
        // {slug}--{workspace}--{owner}
        3 => {
            let (slug, workspace, owner) = (parts[0], parts[1], parts[2]);
            if !is_label(slug) || !is_label(workspace) || !is_label(owner) {
                return None;
            }
            // A numeric leading label with exactly three parts is a
            // malformed port host, not a slug: a slug can never start with
            // a digit (spec 09: lowercase kebab-case, no leading/trailing
            // hyphen).
            if starts_with_digit(slug) {
                return None;
            }
            Some(ParsedAppHost {
                target: AppTarget::SubdomainApp {
                    slug: slug.to_owned(),
                },
                https_upstream: false,
                workspace: workspace.to_owned(),
                owner: owner.to_owned(),
            })
        }
        // {port}{s?}--{agent}--{workspace}--{owner}
        4 => {
            let (port_label, agent, workspace, owner) = (parts[0], parts[1], parts[2], parts[3]);
            let (port, https_upstream) = parse_port_label(port_label)?;
            if !is_label(agent) || !is_label(workspace) || !is_label(owner) {
                return None;
            }
            Some(ParsedAppHost {
                target: AppTarget::Port {
                    port,
                    agent_name: agent.to_owned(),
                },
                https_upstream,
                workspace: workspace.to_owned(),
                owner: owner.to_owned(),
            })
        }
        // Five parts is the reserved preview grammar (spec 26 U3); six or
        // more can only be a mis-encoded label.
        _ => None,
    }
}

/// Backwards-compatible alias kept for the HANDOFFS contract wording.
#[must_use]
pub fn parse_subdomain(host: &str) -> Option<ParsedAppHost> {
    parse_app_host(host)
}

/// Parses a host and maps the slug shape to its [`AppTarget`] directly, for
/// callers that only want the target (the workspace/owner labels are
/// checked against the database row separately).
#[must_use]
pub fn parse_app_target(host: &str) -> Option<AppTarget> {
    parse_app_host(host).map(|parsed| parsed.target)
}

fn starts_with_digit(label: &str) -> bool {
    label.as_bytes().first().is_some_and(u8::is_ascii_digit)
}
