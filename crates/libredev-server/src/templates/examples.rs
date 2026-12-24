//! Embedded starter templates served at `/api/v1/templates/examples`
//! (spec 04 "Starter templates").
//!
//! The canonical inventory lives in the repository-root `templates/`
//! directory. Each starter is embedded at compile time with `include_str!`
//! (one file per starter member; the v1 inventory is short and additions go
//! through the schema lane) and served through the examples manifest. The
//! archive endpoint rebuilds a distribution tar from the embedded files, so
//! `example_id` pushes carry exactly the shipped starter bytes.

use serde::Serialize;

/// Id of the docker-local starter (also the golden-path compose seed id).
pub const DOCKER_LOCAL_ID: &str = "docker-local";

const DOCKER_LOCAL_MANIFEST: &str =
    include_str!("../../../../templates/docker-local/libredev.yaml");
const DOCKER_LOCAL_MAIN_TF: &str = include_str!("../../../../templates/docker-local/main.tf");

/// One entry of the examples manifest (spec 04: `id`, `name`, `description`,
/// `icon`, `tags`, `markdown`, `path`).
#[derive(Debug, Clone, Serialize)]
pub struct ExampleTemplate {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub icon: &'static str,
    pub tags: &'static [&'static str],
    /// Repository path the starter was embedded from.
    pub path: &'static str,
    /// Optional template documentation; empty for the embedded starter.
    pub markdown: &'static str,
}

/// The embedded starter inventory, in stable id order.
#[must_use]
pub fn examples() -> Vec<ExampleTemplate> {
    vec![ExampleTemplate {
        id: DOCKER_LOCAL_ID,
        name: "Docker (local)",
        description: "A local Docker container workspace with one agent and code-server.",
        icon: "/icon/docker.svg",
        tags: &["linux", "docker"],
        path: "templates/docker-local",
        markdown: "",
    }]
}

/// Look up one starter by id.
#[must_use]
pub fn example(id: &str) -> Option<ExampleTemplate> {
    examples().into_iter().find(|entry| entry.id == id)
}

/// The starter's root manifest text. The template builder composes against
/// this shipped manifest so a composed archive carries the same inventory
/// bytes the starter flow imports.
#[must_use]
pub fn manifest(id: &str) -> Option<&'static str> {
    match id {
        DOCKER_LOCAL_ID => Some(DOCKER_LOCAL_MANIFEST),
        _ => None,
    }
}

/// Build the distribution tar for one starter: the shipped files at the
/// archive root, in a deterministic order.
#[must_use]
pub fn archive(id: &str) -> Option<Vec<u8>> {
    let files: &[(&str, &str)] = match id {
        DOCKER_LOCAL_ID => &[
            ("libredev.yaml", DOCKER_LOCAL_MANIFEST),
            ("main.tf", DOCKER_LOCAL_MAIN_TF),
        ],
        _ => return None,
    };
    let mut builder = tar::Builder::new(Vec::new());
    for (path, contents) in files {
        let bytes = contents.as_bytes();
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::Regular);
        header
            .set_path(path)
            .unwrap_or_else(|_| panic!("embedded starter path {path} must be valid"));
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append(&header, bytes)
            .unwrap_or_else(|_| panic!("append embedded starter {path}"));
    }
    Some(
        builder
            .into_inner()
            .expect("in-memory tar build cannot fail"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::templates::archive::{ValidatedArchive, validate_archive};

    #[test]
    fn docker_local_is_listed() {
        let listed = examples();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, DOCKER_LOCAL_ID);
        assert_eq!(listed[0].markdown, "");
        assert!(example("nope").is_none());
    }

    #[test]
    fn docker_local_archive_passes_import_validation() {
        let archive = archive(DOCKER_LOCAL_ID).expect("embedded archive");
        let validated: ValidatedArchive = validate_archive(&archive).expect("starter imports");
        assert!(validated.contains_root_manifest());
        assert!(validated.readme.is_none());
        assert!(validated.paths.iter().any(|path| path == "main.tf"));
    }

    #[test]
    fn unknown_examples_have_no_archive() {
        assert!(archive("aws-linux").is_none());
    }
}
