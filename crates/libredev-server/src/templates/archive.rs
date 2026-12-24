//! Server-side validation of an uploaded template archive (spec 04
//! "Template directory and manifest format").
//!
//! Import validation runs in the control plane before any job enqueues: the
//! archive must be a tar (optionally gzip-wrapped) whose root holds at most
//! one `libredev.yaml`; absolute paths, `..` traversals, and symlink/hardlink
//! entries are rejected; only an explicit extension allowlist is accepted;
//! total uncompressed size and entry count are capped; and a root
//! `README.md` is captured as the version readme. Default ignores (`.git`,
//! `.terraform`, `.DS_Store`, `*.tfstate*`) drop entries before the
//! allowlist check, mirroring the manifest's own ignore defaults.

use std::io::Read as _;

use flate2::read::GzDecoder;

/// Multipart field carrying the archive body (Coder parity).
pub const MULTIPART_FIELD: &str = "file";
/// Hard cap on the multipart request body.
pub const MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024;
/// Cap on the inflated archive, guarding against gzip bombs.
pub const MAX_UNCOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
/// Cap on the number of archive entries.
pub const MAX_ENTRIES: u64 = 2048;
/// Cap on the captured root `README.md`.
pub const MAX_README_BYTES: usize = 256 * 1024;
/// Cap on the captured root `libredev.yaml` manifest.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Archive-root manifest filename.
pub const MANIFEST_PATH: &str = "libredev.yaml";

/// Extensions the importer accepts for any non-ignored file. The allowlist
/// grows deliberately (spec 04): `.tf`/`.tfvars`/`.tf.json` are the template
/// sources; the rest are manifests, scripts, and documentation.
const ALLOWED_EXTENSIONS: &[&str] = &[
    ".tf", ".tfvars", ".tf.json", ".tpl", ".md", ".sh", ".json", ".yaml", ".yml",
];

/// Directory or file names dropped before allowlist validation.
const IGNORED_NAMES: &[&str] = &[".git", ".terraform", ".DS_Store"];

/// One retained regular file from a validated template archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveFile {
    pub path: String,
    pub data: Vec<u8>,
}

/// A validated archive, ready to store and enqueue.
#[derive(Debug, Clone)]
pub struct ValidatedArchive {
    /// Relative paths of retained import inputs, in archive order. The root
    /// manifest and README are captured separately and also appear in `files`.
    pub paths: Vec<String>,
    /// Every retained file, including the root manifest and README. Source
    /// editing uses this lossless view instead of reconstructing an archive
    /// from the import-only `paths` list.
    pub files: Vec<ArchiveFile>,
    /// The captured root manifest bytes, when a `libredev.yaml` was present.
    pub manifest: Option<Vec<u8>>,
    /// The captured root `README.md` (spec 04: version readme), when present.
    pub readme: Option<String>,
}

impl ValidatedArchive {
    /// Whether a root manifest was supplied. Import is accepted without one
    /// (Coder parity for `example_id` pushes), but callers may warn.
    #[must_use]
    pub fn contains_root_manifest(&self) -> bool {
        self.manifest.is_some()
    }
}

/// Build a deterministic distribution tar from regular-file entries: the
/// entries land in the given order with fixed mode `0o644`, zero ids, and no
/// directory entries, so the same input files always produce the same bytes.
/// This is the archive shape import validation accepts, and the shape the
/// template builder composes; `validate_archive` is the round-trip contract.
#[must_use]
pub fn build_archive(files: &[ArchiveFile]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for file in files {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        // Paths arrive validated or embedded; a path the tar crate refuses
        // (absolute, traversal) can never have been accepted upstream.
        header
            .set_path(&file.path)
            .unwrap_or_else(|_| panic!("archive path `{}` must be storable", file.path));
        header.set_size(file.data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append(&header, file.data.as_slice())
            .unwrap_or_else(|_| panic!("append archive path `{}`", file.path));
    }
    builder
        .into_inner()
        .expect("in-memory tar build cannot fail")
}

/// # Errors
///
/// Returns a validation message for a malformed archive or a policy
/// violation. The caller maps every message to HTTP 400.
pub fn validate_archive(bytes: &[u8]) -> Result<ValidatedArchive, String> {
    let tar_bytes = inflate_if_gzip(bytes)?;
    let mut archive = tar::Archive::new(std::io::Cursor::new(&tar_bytes));

    let mut entries: u64 = 0;
    let mut inflated: u64 = 0;
    let mut paths = Vec::new();
    let mut files = Vec::new();
    let mut manifest: Option<Vec<u8>> = None;
    let mut readme: Option<String> = None;

    let fields = archive
        .entries()
        .map_err(|error| format!("could not read archive entries: {error}"))?;
    for entry in fields {
        let entry = entry.map_err(|error| format!("malformed archive entry: {error}"))?;
        entries += 1;
        if entries > MAX_ENTRIES {
            return Err(format!("archive exceeds the {MAX_ENTRIES}-entry limit"));
        }

        let raw = entry
            .path()
            .map_err(|_| "archive entry path is not valid UTF-8".to_owned())?
            .to_string_lossy()
            .into_owned();
        let path = sanitize_path(&raw).ok_or_else(|| {
            format!("archive entry `{raw}` is an absolute path or escapes the archive root")
        })?;

        if is_ignored(&path) {
            // Ignored entries never reach the allowlist, the manifest probe,
            // or the readme capture.
            continue;
        }

        let kind = entry.header().entry_type();
        if kind.is_symlink() || kind.is_hard_link() {
            return Err(format!(
                "archive entry `{path}` is a link, which imports reject"
            ));
        }
        if kind.is_dir() {
            continue;
        }
        if !kind.is_file() {
            return Err(format!(
                "archive entry `{path}` is a special file, which imports reject"
            ));
        }

        let allowance = MAX_UNCOMPRESSED_BYTES.saturating_sub(inflated);
        let mut data = Vec::new();
        let read = entry
            .take(allowance + 1)
            .read_to_end(&mut data)
            .map_err(|error| format!("could not read archive entry `{path}`: {error}"))?;
        inflated += read as u64;
        if inflated > MAX_UNCOMPRESSED_BYTES {
            return Err(format!(
                "archive exceeds the {MAX_UNCOMPRESSED_BYTES}-byte uncompressed limit"
            ));
        }

        if path == MANIFEST_PATH {
            if manifest.is_some() {
                return Err("archive root holds more than one `libredev.yaml`".to_owned());
            }
            if data.len() > MAX_MANIFEST_BYTES {
                return Err(format!(
                    "`{MANIFEST_PATH}` exceeds the {MAX_MANIFEST_BYTES}-byte limit"
                ));
            }
            manifest = Some(data.clone());
            files.push(ArchiveFile { path, data });
            continue;
        }
        if path == "README.md" {
            if data.len() > MAX_README_BYTES {
                return Err(format!(
                    "`README.md` exceeds the {MAX_README_BYTES}-byte limit"
                ));
            }
            readme = Some(String::from_utf8_lossy(&data).into_owned());
            files.push(ArchiveFile { path, data });
            continue;
        }

        validate_extension(&path)?;
        paths.push(path.clone());
        files.push(ArchiveFile { path, data });
    }

    if entries == 0 {
        return Err("archive contains no files".to_owned());
    }
    Ok(ValidatedArchive {
        paths,
        files,
        manifest,
        readme,
    })
}

/// Accepts both a raw tar and a gzip stream (`1f 8b` magic), matching the
/// bridge `archive` helper that reads either shape. A `take` bound stops a
/// gzip bomb one byte past the uncompressed cap.
fn inflate_if_gzip(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    if bytes.starts_with(&[0x1f, 0x8b]) {
        GzDecoder::new(bytes)
            .take(MAX_UNCOMPRESSED_BYTES + 1)
            .read_to_end(&mut out)
            .map_err(|error| format!("could not decompress archive: {error}"))?;
    } else {
        std::io::Cursor::new(bytes)
            .take(MAX_UNCOMPRESSED_BYTES + 1)
            .read_to_end(&mut out)
            .map_err(|error| format!("could not read archive: {error}"))?;
    }
    if out.len() as u64 > MAX_UNCOMPRESSED_BYTES {
        return Err(format!(
            "archive exceeds the {MAX_UNCOMPRESSED_BYTES}-byte uncompressed limit"
        ));
    }
    Ok(out)
}

/// Collapses separators and `.` segments and rejects absolute paths, empty
/// segments, drive or scheme prefixes, and any `..` component. `None` marks
/// an unsafe path.
fn sanitize_path(raw: &str) -> Option<String> {
    let unified = raw.replace('\\', "/");
    if unified.is_empty() || unified.starts_with('/') {
        return None;
    }
    let mut segments = Vec::new();
    for segment in unified.split('/') {
        match segment {
            "" | "." => {}
            ".." => return None,
            // Rejects Windows drive prefixes (`C:`) and URL schemes.
            _ if segment.contains(':') => return None,
            other => segments.push(other),
        }
    }
    (!segments.is_empty()).then(|| segments.join("/"))
}

/// True when any path element is an ignored name or the file is Terraform
/// state (`*.tfstate*`).
fn is_ignored(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    IGNORED_NAMES.contains(&name)
        || path
            .split('/')
            .any(|segment| IGNORED_NAMES.contains(&segment))
        || name.contains(".tfstate")
}

/// Enforces the extension allowlist on the final path segment.
fn validate_extension(path: &str) -> Result<(), String> {
    let name = path.rsplit('/').next().unwrap_or(path);
    if ALLOWED_EXTENSIONS.iter().any(|ext| name.ends_with(ext)) {
        return Ok(());
    }
    Err(format!("archive entry `{path}` is not allowlisted"))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::io::Write as _;

    pub(crate) fn add_file(builder: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8]) {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_path(path).expect("path");
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, data).expect("append");
    }

    pub(crate) fn tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, data) in entries {
            add_file(&mut builder, path, data);
        }
        builder.into_inner().expect("finish tar")
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).expect("write gzip");
        encoder.finish().expect("finish gzip")
    }

    /// One ustar entry crafted byte-for-byte. The `tar` builder validates
    /// entry paths itself and refuses absolute or `..` names at
    /// construction, so archives from other tools can still contain them;
    /// that is the input `validate_archive` must defend against.
    fn raw_ustar_entry(path: &str, data: &[u8]) -> Vec<u8> {
        let name = path.as_bytes();
        assert!(name.len() < 100, "name fits the ustar name field");
        let mut header = [b' '; 512];
        header[..name.len()].copy_from_slice(name);
        let mut field = |range: std::ops::Range<usize>, value: u64| {
            let width = range.end - range.start - 1;
            let text = format!("{value:0width$o}\0");
            header[range.clone()].copy_from_slice(text.as_bytes());
        };
        field(100..108, 0o644); // mode
        field(108..116, 0); // uid
        field(116..124, 0); // gid
        field(124..136, data.len() as u64); // size
        field(136..148, 0); // mtime
        header[156] = b'0'; // regular file
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        // The checksum sums the header with the checksum field as spaces.
        let sum: u32 = header.iter().map(|byte| u32::from(*byte)).sum();
        header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let mut entry = header.to_vec();
        entry.extend_from_slice(data);
        let pad = (512 - data.len() % 512) % 512;
        entry.extend(std::iter::repeat_n(0, pad));
        entry
    }

    fn raw_tar_bytes(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (path, data) in entries {
            bytes.extend_from_slice(&raw_ustar_entry(path, data));
        }
        bytes.extend_from_slice(&[0; 1024]);
        bytes
    }

    #[test]
    fn accepts_a_minimal_manifest_and_main() {
        let archive = tar_bytes(&[
            ("libredev.yaml", b"version: 1\n"),
            ("main.tf", b"resource \"libredev_agent\" \"a\" {}\n"),
        ]);
        let validated = validate_archive(&archive).expect("valid archive");
        assert!(validated.contains_root_manifest());
        assert_eq!(validated.paths, vec!["main.tf".to_owned()]);
        assert!(validated.readme.is_none());
    }

    #[test]
    fn retains_manifest_readme_and_source_files_for_editing() {
        let archive = tar_bytes(&[
            ("libredev.yaml", b"version: 1\n"),
            ("main.tf", b"variable \"image\" {}\n"),
            ("README.md", b"# Starter\n"),
        ]);
        let validated = validate_archive(&archive).expect("valid archive");
        let files: Vec<(&str, &[u8])> = validated
            .files
            .iter()
            .map(|file| (file.path.as_str(), file.data.as_slice()))
            .collect();
        assert_eq!(
            files,
            vec![
                ("libredev.yaml", &b"version: 1\n"[..]),
                ("main.tf", &b"variable \"image\" {}\n"[..]),
                ("README.md", &b"# Starter\n"[..]),
            ]
        );
        assert_eq!(validated.paths, vec!["main.tf".to_owned()]);
    }

    #[test]
    fn duplicate_source_entries_remain_visible_to_the_editing_layer() {
        // Normal duplicate entries were accepted before source editing existed;
        // preserve import compatibility and let the editing endpoint reject a
        // lossy round-trip explicitly instead of changing validation globally.
        let archive = tar_bytes(&[("main.tf", b"first"), ("./main.tf", b"second")]);
        let validated = validate_archive(&archive).expect("existing import behavior");
        assert_eq!(validated.files.len(), 2);
        assert!(validated.files.iter().all(|file| file.path == "main.tf"));
    }

    #[test]
    fn accepts_a_gzip_stream() {
        let archive = gzip(&tar_bytes(&[("libredev.yaml", b"version: 1\n")]));
        assert!(
            validate_archive(&archive)
                .expect("gzip valid")
                .contains_root_manifest()
        );
    }

    #[test]
    fn captures_root_readme_as_version_readme() {
        let archive = tar_bytes(&[
            ("libredev.yaml", b"version: 1\n"),
            ("README.md", b"# Starter\n"),
        ]);
        assert_eq!(
            validate_archive(&archive).expect("valid").readme.as_deref(),
            Some("# Starter\n")
        );
    }

    #[test]
    fn rejects_absolute_and_traversal_paths() {
        for path in [
            "/etc/passwd",
            "../escape.tf",
            "a/../../b.tf",
            "C:/Windows/tf.tf",
        ] {
            let archive = raw_tar_bytes(&[("libredev.yaml", b"v: 1\n"), (path, b"x")]);
            assert!(
                validate_archive(&archive).is_err(),
                "path {path} must be rejected"
            );
        }
    }

    #[test]
    fn rejects_non_allowlisted_extensions() {
        let archive = tar_bytes(&[("libredev.yaml", b"v: 1\n"), ("payload.exe", b"binary")]);
        let error = validate_archive(&archive).expect_err("exe rejected");
        assert!(error.contains("not allowlisted"));
    }

    #[test]
    fn drops_default_ignores() {
        let archive = tar_bytes(&[
            ("libredev.yaml", b"v: 1\n"),
            (".git/config", b"secret"),
            ("main.tf", b"x"),
            ("terraform.tfstate", b"{}"),
            ("sub/.terraform/modules.json", b"{}"),
        ]);
        let validated = validate_archive(&archive).expect("ignored entries dropped");
        assert_eq!(validated.paths, vec!["main.tf".to_owned()]);
    }

    #[test]
    fn rejects_more_than_one_root_manifest() {
        let mut builder = tar::Builder::new(Vec::new());
        add_file(&mut builder, "libredev.yaml", b"v: 1\n");
        // A second entry that also normalizes to the manifest name.
        add_file(&mut builder, "./libredev.yaml", b"v: 1\n");
        let archive = builder.into_inner().expect("finish tar");
        assert!(validate_archive(&archive).is_err());
    }

    #[test]
    fn accepts_no_manifest_as_example_parity() {
        let archive = tar_bytes(&[("main.tf", b"x")]);
        assert!(
            !validate_archive(&archive)
                .expect("no manifest ok")
                .contains_root_manifest()
        );
    }

    #[test]
    fn rejects_symlink_entries() {
        let mut builder = tar::Builder::new(Vec::new());
        add_file(&mut builder, "libredev.yaml", b"v: 1\n");
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_path("evil.tf").expect("path");
        header.set_link_name("main.tf").expect("link");
        // tar 0.4.x rejects a NUL size field when reading entries back.
        header.set_size(0);
        header.set_cksum();
        builder.append(&header, std::io::empty()).expect("append");
        let archive = builder.into_inner().expect("finish tar");
        let error = validate_archive(&archive).expect_err("symlink rejected");
        assert!(error.contains("link"));
    }

    #[test]
    fn rejects_empty_and_malformed_archives() {
        assert!(validate_archive(b"not an archive at all").is_err());
        let empty = tar_bytes(&[]);
        assert!(validate_archive(&empty).is_err());
    }
}
