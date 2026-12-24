//! Static template requirement extraction.
//!
//! `data "libredev_external_auth"` blocks declare provider IDs, never tokens.
//! Literal IDs make the immutable version's requirements reviewable before a
//! workspace is created. Dynamic expressions are rejected with an actionable
//! validation error instead of being silently ignored.

use std::collections::BTreeMap;

use hcl::Expression;
use libredev_types::ExternalAuthRequirement;

use crate::templates::{ArchiveFile, ValidatedArchive};

use super::{ExternalAuthError, validate_provider_id};

const MAX_REQUIREMENTS: usize = 32;

pub fn requirements_from_archive(
    archive: &ValidatedArchive,
) -> Result<Vec<ExternalAuthRequirement>, ExternalAuthError> {
    let mut requirements = BTreeMap::<String, bool>::new();
    for file in &archive.files {
        if file.path.ends_with(".tf") {
            let source = std::str::from_utf8(&file.data).map_err(|_| {
                ExternalAuthError::Validation(format!("Template file {} must be UTF-8.", file.path))
            })?;
            parse_hcl(file, source, &mut requirements)?;
        } else if file.path.ends_with(".tf.json") {
            let value: serde_json::Value = serde_json::from_slice(&file.data).map_err(|_| {
                ExternalAuthError::Validation(format!(
                    "Template file {} is not valid Terraform JSON.",
                    file.path
                ))
            })?;
            parse_json(file, &value, &mut requirements)?;
        }
    }
    Ok(merge_requirements(
        requirements
            .into_iter()
            .map(|(id, optional)| ExternalAuthRequirement { id, optional })
            .collect(),
        &[],
    )?)
}

/// Merge API-declared and source-declared requirements. A requirement is
/// required when any declaration marks it required; duplicates collapse by ID.
pub fn merge_requirements(
    mut left: Vec<ExternalAuthRequirement>,
    right: &[ExternalAuthRequirement],
) -> Result<Vec<ExternalAuthRequirement>, ExternalAuthError> {
    left.extend(right.iter().cloned());
    let mut merged = BTreeMap::<String, bool>::new();
    for requirement in left {
        validate_provider_id(&requirement.id)?;
        merged
            .entry(requirement.id)
            .and_modify(|optional| *optional &= requirement.optional)
            .or_insert(requirement.optional);
    }
    if merged.len() > MAX_REQUIREMENTS {
        return Err(ExternalAuthError::Validation(format!(
            "A template version can declare at most {MAX_REQUIREMENTS} external auth providers."
        )));
    }
    Ok(merged
        .into_iter()
        .map(|(id, optional)| ExternalAuthRequirement { id, optional })
        .collect())
}

fn parse_hcl(
    file: &ArchiveFile,
    source: &str,
    output: &mut BTreeMap<String, bool>,
) -> Result<(), ExternalAuthError> {
    let body: hcl::Body = source.parse().map_err(|_| {
        ExternalAuthError::Validation(format!("Template file {} is not valid HCL.", file.path))
    })?;
    for block in body.blocks().filter(|block| {
        block.identifier.as_str() == "data"
            && block.labels.first().map(hcl::BlockLabel::as_str) == Some("libredev_external_auth")
    }) {
        let id = block
            .body
            .attributes()
            .find(|attribute| attribute.key.as_str() == "id")
            .ok_or_else(|| {
                ExternalAuthError::Validation(format!(
                    "libredev_external_auth in {} requires a literal id.",
                    file.path
                ))
            })
            .and_then(|attribute| string_expression(attribute.expr()).map_err(|_| {
                ExternalAuthError::Validation(format!(
                    "libredev_external_auth id in {} must be a literal string so requirements can be reviewed before creation.",
                    file.path
                ))
            }))?;
        let optional = block
            .body
            .attributes()
            .find(|attribute| attribute.key.as_str() == "optional")
            .map(|attribute| match attribute.expr() {
                Expression::Bool(value) => Ok(*value),
                _ => Err(ExternalAuthError::Validation(format!(
                    "libredev_external_auth optional in {} must be a literal boolean.",
                    file.path
                ))),
            })
            .transpose()?
            .unwrap_or(false);
        insert(output, id, optional);
    }
    Ok(())
}

fn string_expression(expression: &Expression) -> Result<String, ()> {
    match expression {
        Expression::String(value) => Ok(value.clone()),
        Expression::Parenthesis(inner) => string_expression(inner),
        _ => Err(()),
    }
}

fn parse_json(
    file: &ArchiveFile,
    value: &serde_json::Value,
    output: &mut BTreeMap<String, bool>,
) -> Result<(), ExternalAuthError> {
    let Some(blocks) = value
        .get("data")
        .and_then(|data| data.get("libredev_external_auth"))
        .and_then(serde_json::Value::as_object)
    else {
        return Ok(());
    };
    for (name, block) in blocks {
        let id = block
            .get("id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                ExternalAuthError::Validation(format!(
                    "libredev_external_auth.{name} in {} requires a literal string id.",
                    file.path
                ))
            })?;
        let optional = match block.get("optional") {
            None => false,
            Some(serde_json::Value::Bool(value)) => *value,
            Some(_) => {
                return Err(ExternalAuthError::Validation(format!(
                    "libredev_external_auth.{name} optional in {} must be a boolean.",
                    file.path
                )));
            }
        };
        insert(output, id.to_owned(), optional);
    }
    Ok(())
}

fn insert(output: &mut BTreeMap<String, bool>, id: String, optional: bool) {
    output
        .entry(id)
        .and_modify(|current| *current &= optional)
        .or_insert(optional);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive(files: &[(&str, &str)]) -> ValidatedArchive {
        ValidatedArchive {
            paths: files.iter().map(|(path, _)| (*path).to_owned()).collect(),
            files: files
                .iter()
                .map(|(path, source)| ArchiveFile {
                    path: (*path).to_owned(),
                    data: source.as_bytes().to_vec(),
                })
                .collect(),
            manifest: None,
            readme: None,
        }
    }

    #[test]
    fn extracts_hcl_and_json_and_deduplicates_required_wins() {
        let archive = archive(&[
            (
                "main.tf",
                r#"
                data "libredev_external_auth" "github" { id = "github" }
                data "libredev_external_auth" "gitlab" {
                  id       = "gitlab"
                  optional = true
                }
                "#,
            ),
            (
                "extra.tf.json",
                r#"{"data":{"libredev_external_auth":{"git": {"id":"gitlab","optional":false},"gitea":{"id":"gitea","optional":true}}}}"#,
            ),
        ]);
        let requirements = requirements_from_archive(&archive).expect("requirements");
        assert_eq!(
            requirements,
            vec![
                ExternalAuthRequirement {
                    id: "gitea".to_owned(),
                    optional: true
                },
                ExternalAuthRequirement {
                    id: "github".to_owned(),
                    optional: false
                },
                ExternalAuthRequirement {
                    id: "gitlab".to_owned(),
                    optional: false
                },
            ]
        );
    }

    #[test]
    fn dynamic_ids_are_rejected_instead_of_ignored() {
        let archive = archive(&[(
            "main.tf",
            r#"data "libredev_external_auth" "git" { id = var.provider }"#,
        )]);
        let error = requirements_from_archive(&archive).expect_err("dynamic id");
        assert!(error.to_string().contains("literal string"));
    }
}
