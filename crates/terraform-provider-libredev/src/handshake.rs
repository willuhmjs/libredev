//! go-plugin handshake: magic cookie validation, protocol negotiation, and
//! the stdout announcement line.
//!
//! The plugin protocol wraps tfplugin6 gRPC in `HashiCorp` `go-plugin`: the
//! client (OpenTofu/Terraform) launches the provider binary, sets the magic
//! cookie environment variable, reads exactly one `|`-delimited line from
//! stdout, and dials the advertised address. Source for the handshake shape
//! and cookie constant:
//!
//! - `opentofu/opentofu/internal/plugin/plugin.go` (`Handshake`:
//!   `MagicCookieKey: "TF_PLUGIN_MAGIC_COOKIE"`, fixed shared value, "should
//!   NEVER be changed"); the same value is documented publicly in the
//!   Terraform plugin protocol docs.
//! - `hashicorp/go-plugin` `server.go` / `client.go` (line format
//!   `CORE|APP|network|addr|protocol|tlsCert`, `GOPLUGIN_PROTOCOL_VERSIONS`).

use std::ffi::OsStr;
use std::fmt;
use std::net::SocketAddr;

/// Environment variable the client sets to prove the process was launched as
/// a Terraform/OpenTofu plugin.
pub const MAGIC_COOKIE_KEY: &str = "TF_PLUGIN_MAGIC_COOKIE";

/// Public, permanently fixed handshake cookie shared by Terraform and
/// `OpenTofu`. It is an anti-footgun marker, not a secret; see
/// `opentofu/opentofu/internal/plugin/plugin.go`.
pub const MAGIC_COOKIE_VALUE: &str =
    "d602bf8f470bc67ca7faa0386276bbdd4330efaf76d1a219cb4d6991ca9872b2";

/// Environment variable listing the client's acceptable app protocol
/// versions, comma-separated (`go-plugin` `EnvProtocolVersions`).
pub const PROTOCOL_VERSIONS_ENV: &str = "GOPLUGIN_PROTOCOL_VERSIONS";

/// `go-plugin` core protocol version (always 1).
pub const CORE_PROTOCOL_VERSION: u32 = 1;

/// tfplugin major version this provider serves.
pub const APP_PROTOCOL_VERSION: u32 = 6;

/// Why a plugin launch was refused before any port was opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    /// The cookie variable is absent: the binary was executed directly.
    CookieMissing,
    /// The cookie variable is set to an unexpected value.
    CookieMismatch,
    /// The client offered no protocol version this server implements.
    UnsupportedProtocol(String),
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CookieMissing | Self::CookieMismatch => formatter.write_str(
                "This binary is a plugin. These are not meant to be executed directly.\n\
                 Please execute the program that loads these plugins, with their source \
                 directories made visible on the file system.",
            ),
            Self::UnsupportedProtocol(offer) => write!(
                formatter,
                "This plugin only supports tfplugin protocol version \
                 {APP_PROTOCOL_VERSION}; the client offered {offer:?} via {PROTOCOL_VERSIONS_ENV}"
            ),
        }
    }
}

impl std::error::Error for HandshakeError {}

/// Validate the magic cookie supplied in the process environment.
///
/// The comparison is a plain equality check: the value is a public constant,
/// so constant-time comparison would add nothing.
///
/// # Errors
///
/// Returns [`HandshakeError::CookieMissing`] or
/// [`HandshakeError::CookieMismatch`] when the variable is absent or wrong.
pub fn validate_cookie(supplied: Option<&OsStr>) -> Result<(), HandshakeError> {
    let expected = OsStr::new(MAGIC_COOKIE_VALUE);
    match supplied {
        None => Err(HandshakeError::CookieMissing),
        Some(value) if value == expected => Ok(()),
        Some(_) => Err(HandshakeError::CookieMismatch),
    }
}

/// Pick the app protocol version to serve from the client's comma-separated
/// offer. An absent offer means a legacy client that only understands the
/// historical default; this provider speaks only 6, and any modern
/// OpenTofu/Terraform that loads a tfplugin6-only binary offers 6 explicitly.
///
/// # Errors
///
/// Returns [`HandshakeError::UnsupportedProtocol`] when the offer excludes
/// version 6.
pub fn negotiate_app_protocol(offer: Option<&str>) -> Result<u32, HandshakeError> {
    let Some(offer) = offer.filter(|list| !list.trim().is_empty()) else {
        return Ok(APP_PROTOCOL_VERSION);
    };
    let supports_six = offer
        .split(',')
        .filter_map(|entry| entry.trim().parse::<u32>().ok())
        .any(|version| version == APP_PROTOCOL_VERSION);
    if supports_six {
        Ok(APP_PROTOCOL_VERSION)
    } else {
        Err(HandshakeError::UnsupportedProtocol(offer.to_owned()))
    }
}

/// Environment a `go-plugin` client with `AutoMTLS` (`OpenTofu` and Terraform
/// both do) sets to its own leaf certificate in PEM form. The plugin must
/// then serve TLS verified against this PEM and announce its own leaf in
/// [`announce_line`].
pub const CLIENT_CERT_ENV: &str = "PLUGIN_CLIENT_CERT";

/// The one-line stdout announcement a `go-plugin` client parses:
/// `CORE|APP|network|address|protocol|tlsCert`. `tls_cert_der_b64` is the
/// unpadded standard-base64 DER of the leaf the server presents, matching
/// go-plugin's `base64.RawStdEncoding`; the client pins it as its trust
/// anchor. An empty field selects the plaintext (no TLS) channel, which the
/// auto-MTLS clients above reject.
#[must_use]
pub fn announce_line(addr: SocketAddr, tls_cert_der_b64: &str) -> String {
    format!("{CORE_PROTOCOL_VERSION}|{APP_PROTOCOL_VERSION}|tcp|{addr}|grpc|{tls_cert_der_b64}")
}

#[cfg(test)]
mod tests {
    use super::{
        APP_PROTOCOL_VERSION, HandshakeError, MAGIC_COOKIE_KEY, MAGIC_COOKIE_VALUE, announce_line,
        negotiate_app_protocol, validate_cookie,
    };
    use std::ffi::OsStr;
    use std::net::SocketAddr;

    #[test]
    fn cookie_constant_matches_the_public_handshake_value() {
        // Published in opentofu/opentofu internal/plugin/plugin.go and the
        // Terraform plugin protocol docs; "should NEVER be changed".
        assert_eq!(MAGIC_COOKIE_KEY, "TF_PLUGIN_MAGIC_COOKIE");
        assert_eq!(
            MAGIC_COOKIE_VALUE,
            "d602bf8f470bc67ca7faa0386276bbdd4330efaf76d1a219cb4d6991ca9872b2"
        );
    }

    #[test]
    fn cookie_validation_accepts_only_the_exact_value() {
        assert_eq!(validate_cookie(None), Err(HandshakeError::CookieMissing));
        assert_eq!(
            validate_cookie(Some(OsStr::new("deadbeef"))),
            Err(HandshakeError::CookieMismatch)
        );
        assert_eq!(
            validate_cookie(Some(OsStr::new(MAGIC_COOKIE_VALUE))),
            Ok(())
        );
    }

    #[test]
    fn negotiation_selects_six_when_offered() {
        assert_eq!(negotiate_app_protocol(None), Ok(APP_PROTOCOL_VERSION));
        assert_eq!(negotiate_app_protocol(Some("")), Ok(APP_PROTOCOL_VERSION));
        assert_eq!(
            negotiate_app_protocol(Some("5,6")),
            Ok(APP_PROTOCOL_VERSION)
        );
        assert_eq!(
            negotiate_app_protocol(Some(" 6 ")),
            Ok(APP_PROTOCOL_VERSION)
        );
        assert!(matches!(
            negotiate_app_protocol(Some("5")),
            Err(HandshakeError::UnsupportedProtocol(_))
        ));
    }

    #[test]
    fn announcement_line_has_six_fields_and_no_tls_cert() {
        let addr: SocketAddr = "127.0.0.1:4321".parse().expect("loopback addr");
        assert_eq!(announce_line(addr, ""), "1|6|tcp|127.0.0.1:4321|grpc|");
        assert_eq!(
            announce_line(addr, "ZGVyLWRhdGE"),
            "1|6|tcp|127.0.0.1:4321|grpc|ZGVyLWRhdGE"
        );
    }
}
