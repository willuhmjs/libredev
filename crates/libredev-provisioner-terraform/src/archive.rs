//! Safe extraction of template source archives into an empty job directory.

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use sha2::Digest as _;

use crate::error::{Error, Result};

const MAX_FILES: usize = 4_096;
const MAX_UNCOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

/// A deterministic tar archive of the initialized module cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleArchive {
    /// Uncompressed tar bytes suitable for chunked file upload.
    pub bytes: Vec<u8>,
    /// SHA-256 of [`ModuleArchive::bytes`].
    pub sha256: Vec<u8>,
}

/// Archive `.terraform/modules` without following links outside the job.
///
/// Paths are relative to the job directory so extracting the archive restores
/// the cache in place. Headers are normalized to make the content hash stable
/// across checkouts and repeated initialization.
///
/// # Errors
///
/// Returns an error for links, special files, or filesystem failures.
pub fn create_module_archive(job_dir: &Path) -> Result<Option<ModuleArchive>> {
    let root = job_dir.join(".terraform/modules");
    let metadata = match std::fs::symlink_metadata(&root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Error::Io(error)),
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(Error::Validation(
            "module cache root is not a regular directory".into(),
        ));
    }

    let mut entries = Vec::new();
    collect_module_entries(job_dir, &root, &mut entries)?;
    let mut builder = tar::Builder::new(Vec::new());
    for (path, relative, metadata) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_mtime(0);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mode(module_mode(&metadata));
        if metadata.is_dir() {
            header.set_entry_type(tar::EntryType::Directory);
            header.set_size(0);
            header.set_cksum();
            builder.append_data(&mut header, &relative, std::io::empty())?;
        } else {
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(metadata.len());
            header.set_cksum();
            builder.append_data(&mut header, &relative, std::fs::File::open(path)?)?;
        }
    }
    let bytes = builder.into_inner()?;
    let sha256 = sha2::Sha256::digest(&bytes).to_vec();
    Ok(Some(ModuleArchive { bytes, sha256 }))
}

fn collect_module_entries(
    job_dir: &Path,
    directory: &Path,
    entries: &mut Vec<(PathBuf, PathBuf, std::fs::Metadata)>,
) -> Result<()> {
    let metadata = std::fs::symlink_metadata(directory)?;
    let relative = directory
        .strip_prefix(job_dir)
        .map_err(|_| Error::Validation("module cache entry escapes the job directory".into()))?;
    entries.push((directory.to_path_buf(), relative.to_path_buf(), metadata));

    let mut children = std::fs::read_dir(directory)?.collect::<std::io::Result<Vec<_>>>()?;
    children.sort_by_key(std::fs::DirEntry::file_name);
    for child in children {
        let path = child.path();
        let file_type = child.file_type()?;
        if file_type.is_symlink() {
            return Err(Error::Validation(format!(
                "module cache entry {} is a symbolic link",
                path.display()
            )));
        }
        if file_type.is_dir() {
            collect_module_entries(job_dir, &path, entries)?;
        } else if file_type.is_file() {
            let metadata = child.metadata()?;
            let relative = path
                .strip_prefix(job_dir)
                .map_err(|_| {
                    Error::Validation("module cache entry escapes the job directory".into())
                })?
                .to_path_buf();
            entries.push((path, relative, metadata));
        } else {
            return Err(Error::Validation(format!(
                "module cache entry {} is not a regular file or directory",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn module_mode(metadata: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    if metadata.is_dir() || metadata.permissions().mode() & 0o111 != 0 {
        0o755
    } else {
        0o644
    }
}

#[cfg(not(unix))]
fn module_mode(metadata: &std::fs::Metadata) -> u32 {
    if metadata.is_dir() { 0o755 } else { 0o644 }
}

/// Extract a plain tar or gzip-compressed tar archive.
///
/// Links, special files, absolute paths, parent traversal, and files outside
/// the template allowlist are rejected before they can reach the job directory.
pub fn extract(bytes: &[u8], destination: &Path) -> Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(destination)?;
    let reader: Box<dyn Read + '_> = if bytes.starts_with(&[0x1f, 0x8b]) {
        Box::new(flate2::read::GzDecoder::new(bytes))
    } else {
        Box::new(bytes)
    };
    let mut archive = tar::Archive::new(reader);
    let mut files = 0_usize;
    let mut total_bytes = 0_u64;
    let mut manifests = 0_usize;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        validate_path(&path)?;
        let kind = entry.header().entry_type();
        if !kind.is_file() && !kind.is_dir() {
            return Err(Error::Validation(format!(
                "template archive entry {} is not a regular file or directory",
                path.display()
            )));
        }
        if kind.is_dir() {
            entry.unpack_in(destination)?;
            continue;
        }
        files += 1;
        if files > MAX_FILES {
            return Err(Error::Validation(
                "template archive has too many files".into(),
            ));
        }
        total_bytes = total_bytes.saturating_add(entry.size());
        if total_bytes > MAX_UNCOMPRESSED_BYTES {
            return Err(Error::Validation(
                "template archive exceeds the uncompressed size limit".into(),
            ));
        }
        validate_file_name(&path)?;
        if path == Path::new("libredev.yaml") {
            manifests += 1;
        } else if path.file_name().is_some_and(|name| name == "libredev.yaml") {
            return Err(Error::Validation(
                "libredev.yaml must appear only at the archive root".into(),
            ));
        }
        if !entry.unpack_in(destination)? {
            return Err(Error::Validation(format!(
                "template archive entry {} escapes the job directory",
                path.display()
            )));
        }
    }
    if manifests > 1 {
        return Err(Error::Validation(
            "template archive contains duplicate root manifests".into(),
        ));
    }
    Ok(())
}

fn validate_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_) | Component::CurDir))
    {
        return Err(Error::Validation(format!(
            "unsafe template archive path {}",
            path.display()
        )));
    }
    Ok(())
}

fn validate_file_name(path: &Path) -> Result<()> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::Validation("template file name is not UTF-8".into()))?;
    let allowed = [
        ".tf", ".tfvars", ".tf.json", ".tpl", ".md", ".sh", ".json", ".yaml", ".yml",
    ]
    .iter()
    .any(|extension| name.ends_with(extension));
    if allowed {
        Ok(())
    } else {
        Err(Error::Validation(format!(
            "template file {name:?} has a disallowed extension"
        )))
    }
}
