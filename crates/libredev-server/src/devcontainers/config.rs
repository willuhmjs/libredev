//! `devcontainer.json` parsing and the two tar codecs the controller needs
//! (spec 38 sections 3 and 16).
//!
//! Parsing is deliberately narrow. v1 supports `image`, `containerEnv`,
//! `remoteUser`, `postStartCommand`, and `postCreateCommand` (string form);
//! `build`, `features` (top-level or inside an object-form `image`),
//! `compose`, and `initializeCommand` name machinery v1 does not ship and
//! fail the child with `LDC07` wording naming the field, without affecting
//! the parent. Anything else in the document is ignored: the spec pins the
//! unsupported-by-name set, and unknown forward-compatible keys (for
//! example `customizations`) must not brick an otherwise valid config.
//!
//! The tar codecs cover exactly the two archive endpoints the endpoint
//! allow-list exposes: the config read from the parent container (one file
//! comes back as a one-entry tar) and the agent-binary upload into a child
//! (a two-entry tar: the `libredev` directory and the binary inside it).
//! ustar is the format Docker's `GET/PUT /containers/{id}/archive` speaks;
//! pax/GNU extension headers are skipped, never trusted for the payload.

use std::fmt::Write as _;

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Hard ceiling on one `devcontainer.json` document (the archive read is
/// unbounded HTTP; a config file is kilobytes, never megabytes).
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// One parsed v1-supported `devcontainer.json`. Field set per spec 38
/// section 3 steps 1 and 6.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedConfig {
    /// The image reference to run (required; the parser refuses `None`).
    pub image: String,
    /// `containerEnv` entries in document order, ready for `K=V` env lists.
    pub container_env: Vec<(String, String)>,
    /// `remoteUser`, when set.
    pub remote_user: Option<String>,
    /// `postStartCommand`, when set (string form only).
    pub post_start_command: Option<String>,
    /// `postCreateCommand`, when set (string form only).
    pub post_create_command: Option<String>,
}

/// A config the controller refuses to act on: every failure carries
/// `LDC07` wording with the offending field named (spec 38 section 16:
/// "Config parse failure or unsupported field in v1").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Parse the supported subset of a `devcontainer.json` document.
///
/// # Errors
///
/// Returns [`ConfigError`] (`LDC07` wording) for invalid JSON, a missing or
/// non-string `image`, an unsupported field (`build`, `features`, `compose`,
/// `initializeCommand`, object-form `image`, array-form lifecycle commands),
/// or malformed `containerEnv` entries.
pub fn parse_devcontainer_json(bytes: &[u8]) -> Result<ParsedConfig, ConfigError> {
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CONFIG_BYTES {
        return Err(ConfigError(
            "LDC07: devcontainer.json exceeds the supported size limit".to_owned(),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| ConfigError("LDC07: devcontainer.json is not valid UTF-8".to_owned()))?;
    // devcontainer.json allows C/C++ style comments; strip them before the
    // strict JSON parse (jsonc-lite: line and block comments outside
    // strings).
    let stripped = strip_json_comments(text)
        .ok_or_else(|| ConfigError("LDC07: devcontainer.json is not valid JSON".to_owned()))?;
    let root: Value = serde_json::from_str(&stripped).map_err(|error| {
        ConfigError(format!(
            "LDC07: devcontainer.json is not valid JSON: {error}"
        ))
    })?;
    let object = root
        .as_object()
        .ok_or_else(|| ConfigError("LDC07: devcontainer.json must be a JSON object".to_owned()))?;

    for unsupported in ["build", "features", "compose", "initializeCommand"] {
        if object.contains_key(unsupported) {
            return Err(ConfigError(format!(
                "LDC07: `{unsupported}` is not supported in v1 (only `image`-based configs run)"
            )));
        }
    }

    let image = match object.get("image") {
        Some(Value::String(image)) if !image.trim().is_empty() => image.trim().to_owned(),
        Some(Value::Object(_)) => {
            return Err(ConfigError(
                "LDC07: object-form `image` (context/dockerfile/features) is not supported in \
                 v1; provide an image reference string"
                    .to_owned(),
            ));
        }
        Some(_) => {
            return Err(ConfigError(
                "LDC07: `image` must be a non-empty image reference string".to_owned(),
            ));
        }
        None => {
            return Err(ConfigError(
                "LDC07: v1 configs require an `image` field (build configs are unsupported)"
                    .to_owned(),
            ));
        }
    };

    let container_env = parse_container_env(object.get("containerEnv"))?;
    let remote_user = parse_optional_string(object.get("remoteUser"), "remoteUser")?
        .filter(|value| !value.trim().is_empty());
    let post_start_command =
        parse_lifecycle_command(object.get("postStartCommand"), "postStartCommand")?;
    let post_create_command =
        parse_lifecycle_command(object.get("postCreateCommand"), "postCreateCommand")?;

    Ok(ParsedConfig {
        image,
        container_env,
        remote_user,
        post_start_command,
        post_create_command,
    })
}

/// The `config_hash` written to the row: `sha256:<hex>` over the exact
/// config bytes read from the parent container (spec 38 section 5: the
/// reuse/dirty comparison is byte equality through this hash; never
/// fabricated).
#[must_use]
pub fn config_hash(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(7 + digest.len() * 2);
    out.push_str("sha256:");
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn parse_container_env(value: Option<&Value>) -> Result<Vec<(String, String)>, ConfigError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let mut entries = Vec::new();
    match value {
        Value::Object(map) => {
            for (name, value) in map {
                let text = match value {
                    Value::String(text) => text.clone(),
                    Value::Number(number) => number.to_string(),
                    Value::Bool(flag) => flag.to_string(),
                    _ => {
                        return Err(ConfigError(format!(
                            "LDC07: `containerEnv.{name}` must be a string or scalar value"
                        )));
                    }
                };
                validate_env_name(name)?;
                entries.push((name.clone(), text));
            }
        }
        Value::Array(items) => {
            for item in items {
                let text = item.as_str().ok_or_else(|| {
                    ConfigError(
                        "LDC07: `containerEnv` array entries must be `K=V` strings".to_owned(),
                    )
                })?;
                let (name, value) = text.split_once('=').ok_or_else(|| {
                    ConfigError(format!(
                        "LDC07: `containerEnv` array entry {text:?} is not a `K=V` pair"
                    ))
                })?;
                validate_env_name(name)?;
                entries.push((name.to_owned(), value.to_owned()));
            }
        }
        _ => {
            return Err(ConfigError(
                "LDC07: `containerEnv` must be an object or an array of `K=V` strings".to_owned(),
            ));
        }
    }
    Ok(entries)
}

fn validate_env_name(name: &str) -> Result<(), ConfigError> {
    let valid = !name.is_empty()
        && !name.chars().next().is_some_and(|c| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if valid {
        Ok(())
    } else {
        Err(ConfigError(format!(
            "LDC07: `containerEnv` name {name:?} is not a valid variable name"
        )))
    }
}

fn parse_optional_string(
    value: Option<&Value>,
    field: &str,
) -> Result<Option<String>, ConfigError> {
    let Some(value) = value else {
        return Ok(None);
    };
    match value.as_str() {
        Some(text) => Ok(Some(text.to_owned())),
        None => Err(ConfigError(format!("LDC07: `{field}` must be a string"))),
    }
}

/// Lifecycle commands accept the string form only in v1; the array (exec
/// form) fails `LDC07` instead of being silently joined (spec 38 section 3
/// step 6 runs each command as one exec).
fn parse_lifecycle_command(
    value: Option<&Value>,
    field: &str,
) -> Result<Option<String>, ConfigError> {
    let Some(value) = value else {
        return Ok(None);
    };
    match value {
        Value::String(text) if text.trim().is_empty() => Ok(None),
        Value::String(text) => Ok(Some(text.clone())),
        Value::Array(_) => Err(ConfigError(format!(
            "LDC07: `{field}` array form is not supported in v1; use the string (shell) form"
        ))),
        _ => Err(ConfigError(format!("LDC07: `{field}` must be a string"))),
    }
}

/// Strip `//` line and `/* */` block comments outside JSON strings. Returns
/// `None` when a comment marker or quote is malformed (the caller maps that
/// to the plain "not valid JSON" failure).
fn strip_json_comments(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                out.push('"');
                loop {
                    let inner = chars.next()?;
                    out.push(inner);
                    match inner {
                        '"' => break,
                        '\\' => out.push(chars.next()?),
                        _ => {}
                    }
                }
            }
            '/' => match chars.peek()? {
                '/' => {
                    chars.next();
                    for c in chars.by_ref() {
                        if c == '\n' {
                            out.push('\n');
                            break;
                        }
                    }
                }
                '*' => {
                    chars.next();
                    loop {
                        let c = chars.next()?;
                        if c == '*' && chars.peek() == Some(&'/') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => out.push('/'),
            },
            _ => out.push(c),
        }
    }
    Some(out)
}

/// A tar (ustar) entry header plus payload, as read or written here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarEntry {
    /// Entry name relative to the archive root (no leading slash).
    pub name: String,
    /// Unix mode bits (e.g. `0o755`).
    pub mode: u32,
    /// Whether the entry names a directory.
    pub is_dir: bool,
    /// File payload (empty for directories).
    pub data: Vec<u8>,
}

const TAR_BLOCK: usize = 512;

/// Decode every entry of a ustar archive. Extension headers (`x`/`g`) and
/// their payloads are skipped; malformed structure fails the read (the
/// daemon produced something we cannot interpret; never guess).
///
/// # Errors
///
/// Returns a message on truncated or malformed tar structure.
pub fn tar_entries(bytes: &[u8]) -> Result<Vec<TarEntry>, String> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    loop {
        let Some(block) = bytes.get(offset..offset + TAR_BLOCK) else {
            // A stream ending mid-block is truncated input.
            return Err(if offset == 0 {
                "empty tar archive".to_owned()
            } else {
                "truncated tar archive".to_owned()
            });
        };
        if block.iter().all(|byte| *byte == 0) {
            // End-of-archive is two consecutive zero blocks; a stream that
            // stops inside the marker is truncated input, not a clean end.
            let marker_complete = bytes
                .get(offset + TAR_BLOCK..offset + 2 * TAR_BLOCK)
                .is_some_and(|next| next.iter().all(|byte| *byte == 0));
            return if marker_complete {
                Ok(entries)
            } else {
                Err("truncated tar archive".to_owned())
            };
        }
        let header = TarHeader::parse(block)?;
        offset += TAR_BLOCK;
        let data_len = header.size;
        let padded = data_len.div_ceil(TAR_BLOCK) * TAR_BLOCK;
        let data = bytes
            .get(offset..offset + data_len)
            .ok_or_else(|| "truncated tar entry payload".to_owned())?;
        offset += padded;
        match header.type_flag {
            b'5' => entries.push(TarEntry {
                name: header.name,
                mode: header.mode,
                is_dir: true,
                data: Vec::new(),
            }),
            b'0' | 0 => entries.push(TarEntry {
                name: header.name,
                mode: header.mode,
                is_dir: false,
                data: data.to_vec(),
            }),
            // pax extensions (x/g), symlinks and friends are not
            // interpreted in v1; their payload was already stepped over
            // via `offset`.
            _ => {}
        }
    }
}

/// Read the single regular file from a `GET /containers/{id}/archive`
/// response (spec 38 section 3 step 1: the devcontainer.json read). Fails
/// when the response holds a directory or no file at all.
///
/// # Errors
///
/// Returns a message on malformed tar or a directory response.
pub fn tar_single_file(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let entries = tar_entries(bytes)?;
    if entries.iter().any(|entry| !entry.is_dir) && entries.iter().any(|entry| entry.is_dir) {
        // A file path comes back as one entry; a directory comes back as one
        // directory entry plus children. Refuse the mixed shape (config path
        // naming a directory is a config error, not a transport error).
        return Err("archive holds a directory; the config path must name a file".to_owned());
    }
    entries
        .into_iter()
        .find(|entry| !entry.is_dir)
        .map(|entry| entry.data)
        .ok_or_else(|| "archive holds no regular file".to_owned())
}

/// Build the agent-binary upload archive: `libredev/` (0755) plus
/// `libredev/libredev_agent` (0755), uploaded with the archive `path` set to
/// the binary's grandparent directory (spec 38 section 3 step 5).
#[must_use]
pub fn tar_agent_binary(binary: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    write_entry(&mut out, "libredev", 0o755, true, &[]);
    write_entry(&mut out, "libredev/libredev_agent", 0o755, false, binary);
    out.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
    out
}

/// The tar layout matching [`crate::docker::AGENT_BINARY_PATH`]: the upload
/// root (grandparent directory inside the container) and the relative entry
/// path beneath it.
#[must_use]
pub fn agent_upload_layout(agent_path: &str) -> (String, String) {
    let parent = agent_path.rsplit_once('/').map_or("", |(dir, _)| dir);
    let grandparent = parent.rsplit_once('/').map_or("", |(dir, _)| dir);
    let file_name = agent_path
        .rsplit_once('/')
        .map_or(agent_path, |(_, name)| name);
    (grandparent.to_owned(), format!("libredev/{file_name}"))
}

struct TarHeader {
    name: String,
    mode: u32,
    size: usize,
    type_flag: u8,
}

impl TarHeader {
    fn parse(block: &[u8]) -> Result<Self, String> {
        if &block[257..263] != b"ustar\0" {
            return Err("not a ustar archive".to_owned());
        }
        let name_field = field_str(&block[0..100]);
        let prefix = field_str(&block[345..500]);
        let name = if prefix.is_empty() {
            name_field.to_owned()
        } else {
            format!("{prefix}/{name_field}")
        };
        Ok(Self {
            name,
            mode: u32::try_from(parse_octal(&block[100..108]).unwrap_or(0)).unwrap_or(0),
            size: parse_octal(&block[124..136]).ok_or_else(|| "bad tar size field".to_owned())?,
            type_flag: block[156],
        })
    }
}

fn field_str(bytes: &[u8]) -> &str {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

fn parse_octal(bytes: &[u8]) -> Option<usize> {
    let text = field_str(bytes).trim().trim_start_matches('0');
    if text.is_empty() {
        return Some(0);
    }
    usize::from_str_radix(text, 8).ok()
}

fn write_entry(out: &mut Vec<u8>, name: &str, mode: u32, is_dir: bool, data: &[u8]) {
    let mut header = [0u8; TAR_BLOCK];
    let entry_name = if is_dir {
        format!("{name}/")
    } else {
        name.to_owned()
    };
    copy_field(&mut header, 0, 100, entry_name.as_bytes());
    copy_field(&mut header, 100, 8, format!("{mode:07o}").as_bytes());
    copy_field(&mut header, 108, 8, b"0000000"); // uid
    copy_field(&mut header, 116, 8, b"0000000"); // gid
    copy_field(
        &mut header,
        124,
        12,
        format!("{:011o}", data.len()).as_bytes(),
    );
    copy_field(&mut header, 136, 12, b"00000000000"); // mtime 0: stable bytes
    // Checksum starts as spaces, then the sum fills the field.
    header[148..156].fill(b' ');
    header[156] = if is_dir { b'5' } else { b'0' };
    copy_field(&mut header, 257, 6, b"ustar\0");
    copy_field(&mut header, 263, 2, b"00");
    let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
    copy_field(&mut header, 148, 8, format!("{sum:07o}\0").as_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(data);
    let pad = (TAR_BLOCK - data.len() % TAR_BLOCK) % TAR_BLOCK;
    out.resize(out.len() + pad, 0);
}

fn copy_field(header: &mut [u8], offset: usize, len: usize, value: &[u8]) {
    let take = value.len().min(len);
    header[offset..offset + take].copy_from_slice(&value[..take]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<ParsedConfig, ConfigError> {
        parse_devcontainer_json(text.as_bytes())
    }

    #[test]
    fn minimal_image_config_parses() {
        let parsed =
            parse(r#"{"image": "mcr.microsoft.com/devcontainers/base:debian"}"#).expect("parses");
        assert_eq!(parsed.image, "mcr.microsoft.com/devcontainers/base:debian");
        assert_eq!(parsed.container_env, Vec::<(String, String)>::new());
        assert_eq!(parsed.remote_user, None);
        assert_eq!(parsed.post_start_command, None);
    }

    #[test]
    fn full_supported_config_parses() {
        let parsed = parse(
            r#"{
              "image": "ghcr.io/org/img@sha256:aaa",
              "containerEnv": {"MODE": "dev", "COUNT": "2"},
              "remoteUser": "node",
              "postStartCommand": "echo start",
              "postCreateCommand": "echo create"
            }"#,
        )
        .expect("parses");
        // Object-form `containerEnv` is a JSON map: unordered by spec, and
        // the parser serializes it in key order.
        let mut env = parsed.container_env;
        env.sort();
        assert_eq!(
            env,
            vec![
                ("COUNT".to_owned(), "2".to_owned()),
                ("MODE".to_owned(), "dev".to_owned())
            ]
        );
        assert_eq!(parsed.remote_user.as_deref(), Some("node"));
        assert_eq!(parsed.post_start_command.as_deref(), Some("echo start"));
        assert_eq!(parsed.post_create_command.as_deref(), Some("echo create"));
    }

    #[test]
    fn comments_and_scalar_env_values_parse() {
        let parsed = parse(
            r#"{ // line comment
              "image": "alpine:3.20", /* block */
              "containerEnv": ["A=1", "B=x=y"]
            }"#,
        )
        .expect("jsonc-lite parses");
        assert_eq!(
            parsed.container_env,
            vec![
                ("A".to_owned(), "1".to_owned()),
                ("B".to_owned(), "x=y".to_owned())
            ]
        );
    }

    #[test]
    fn unsupported_fields_fail_ldc07_naming_the_field() {
        for (doc, field) in [
            (r#"{"image":"x","build":{"dockerfile":"D"}}"#, "build"),
            (r#"{"image":"x","features":{"gh":{}}}"#, "features"),
            (r#"{"image":"x","compose":["y"]}"#, "compose"),
            (
                r#"{"image":"x","initializeCommand":"echo hi"}"#,
                "initializeCommand",
            ),
        ] {
            let error = parse(doc).expect_err("unsupported");
            assert!(
                error.0.contains("LDC07") && error.0.contains(field),
                "{error}"
            );
        }
    }

    #[test]
    fn missing_nonstring_and_object_image_fail() {
        assert!(parse("{}").expect_err("missing").0.contains("image"));
        assert!(
            parse(r#"{"image": 5}"#)
                .expect_err("type")
                .0
                .contains("image")
        );
        assert!(
            parse(r#"{"image": {"context": "."}}"#)
                .expect_err("object form")
                .0
                .contains("object-form")
        );
    }

    #[test]
    fn lifecycle_array_form_fails_and_unknown_keys_are_ignored() {
        let error = parse(r#"{"image":"x","postStartCommand":["echo","hi"]}"#).expect_err("array");
        assert!(error.0.contains("postStartCommand") && error.0.contains("string"));
        let parsed = parse(r#"{"image":"x","customizations":{"vscode":{"extensions":[]}}}"#)
            .expect("forward-compatible keys are ignored");
        assert_eq!(parsed.image, "x");
    }

    #[test]
    fn malformed_container_env_fails() {
        assert!(parse(r#"{"image":"x","containerEnv":{"9BAD":"v"}}"#).is_err());
        assert!(parse(r#"{"image":"x","containerEnv":{"A":{"nested":"v"}}}"#).is_err());
        assert!(parse(r#"{"image":"x","containerEnv":["NOEQ"]}"#).is_err());
    }

    #[test]
    fn config_hash_is_stable_and_prefixed() {
        let a = config_hash(b"{\"image\":\"x\"}");
        assert_eq!(a, config_hash(b"{\"image\":\"x\"}"));
        assert_ne!(a, config_hash(b"{\"image\":\"y\"}"));
        assert!(a.starts_with("sha256:"));
        assert_eq!(a.len(), "sha256:".len() + 64);
    }

    #[test]
    fn agent_tar_roundtrips_through_the_reader() {
        let binary = b"\x7fELF fake binary".to_vec();
        let tar = tar_agent_binary(&binary);
        let entries = tar_entries(&tar).expect("valid tar");
        assert_eq!(entries.len(), 2);
        assert!(entries[0].is_dir && entries[0].name == "libredev/");
        assert_eq!(entries[1].name, "libredev/libredev_agent");
        assert_eq!(entries[1].mode, 0o755);
        assert_eq!(entries[1].data, binary);
    }

    #[test]
    fn single_file_read_accepts_one_file_and_refuses_a_directory() {
        let mut tar = Vec::new();
        write_entry(
            &mut tar,
            "devcontainer.json",
            0o644,
            false,
            b"{\"image\":\"x\"}",
        );
        tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        assert_eq!(
            tar_single_file(&tar).expect("file"),
            b"{\"image\":\"x\"}".to_vec()
        );

        let mut dir_tar = Vec::new();
        write_entry(&mut dir_tar, "ide", 0o755, true, &[]);
        write_entry(&mut dir_tar, "ide/devcontainer.json", 0o644, false, b"{}");
        dir_tar.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        assert!(
            tar_single_file(&dir_tar)
                .expect_err("directory")
                .contains("directory")
        );
    }

    #[test]
    fn upload_layout_matches_the_agent_binary_path() {
        let (root, rel) = agent_upload_layout(crate::devcontainers::docker::AGENT_BINARY_PATH);
        assert_eq!(root, "/usr/local/lib");
        assert_eq!(rel, "libredev/libredev_agent");
    }

    #[test]
    fn truncated_tar_fails_rather_than_guessing() {
        assert!(tar_entries(&[0u8; 100]).is_err());
        let mut tar = tar_agent_binary(b"payload");
        tar.truncate(tar.len() - 10); // cut into the end-of-archive marker
        assert!(tar_entries(&tar).is_err());
    }
}
