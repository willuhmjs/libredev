//! `libredev users oidc-claims` — the authenticated user's own merged OIDC
//! claims.
//!
//! The read rides the SELF-service route (`GET /users/me/oidc-claims`)
//! through the typed SDK's [`libredev_client::Client::oidc_claims`]; the
//! deployment-admin view (`/debug/users/{user}/oidc-claims`, gate 83) is a
//! different surface and deliberately not reachable from this verb.
//!
//! Output contract:
//!
//! - The wire body is the flattened claims object itself. JSON output
//!   re-emits that object verbatim (pretty), preserving nested structure.
//! - Table output is one `key`/`value` row per top-level claim, explicitly
//!   sorted by key (the renderer sorts rather than trusting `Map`'s
//!   iteration order, which depends on build features). Scalar claims
//!   render bare; arrays and objects render as compact JSON.
//! - Values the server redacted (`[redacted]`) are displayed as the server
//!   sent them; the CLI never invents, un-redacts, or reorders values.
//! - Non-OIDC accounts fail server-side with a 400; the error envelope is
//!   surfaced verbatim and nothing is printed to stdout.

use std::io::Write;

use anyhow::Result;
use serde_json::{Map, Value};

use crate::cli::OutputFormat;
use crate::EXIT_OK;

/// Run `libredev users oidc-claims`.
pub(crate) async fn run(
    output: OutputFormat,
    client: &libredev_client::Client,
    out: &mut dyn Write,
) -> Result<i32> {
    let response = client.oidc_claims().await?;
    match output {
        OutputFormat::Json => {
            writeln!(out, "{}", serde_json::to_string_pretty(&Value::Object(response.claims))?)?;
        }
        OutputFormat::Table => {
            write!(out, "{}", render_claims_table(&response.claims))?;
        }
    }
    Ok(EXIT_OK)
}

/// Render the top-level claims as a fixed two-column table. Keys sort
/// deterministically (explicitly sorted rather than relying on `Map`'s
/// iteration shape, which is wire order when serde_json's `preserve_order`
/// feature is unified into the build); missing claims print only the header
/// so an empty document is visibly empty rather than silently absent.
fn render_claims_table(claims: &Map<String, Value>) -> String {
    let mut rows: Vec<(String, String)> = claims
        .iter()
        .map(|(key, value)| (key.clone(), claim_cell(value)))
        .collect();
    rows.sort_by(|left, right| left.0.cmp(&right.0));
    let width = rows
        .iter()
        .map(|(key, _)| key.chars().count())
        .max()
        .unwrap_or(0)
        .max("key".chars().count());
    let mut rendered = String::new();
    rendered.push_str("key");
    rendered.push_str(&" ".repeat(width - "key".len()));
    rendered.push_str("  value\n");
    for (key, value) in &rows {
        rendered.push_str(key);
        rendered.push_str(&" ".repeat(width - key.chars().count()));
        rendered.push_str("  ");
        rendered.push_str(value);
        rendered.push('\n');
    }
    rendered
}

/// One claim value as one table cell: strings pass through verbatim (the
/// server's `[redacted]` markers included), nulls render empty, and
/// composites render as compact JSON.
fn claim_cell(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn table_is_sorted_with_scalar_and_composite_cells() {
        // Deliberately unsorted insertion order: if the map ever iterates
        // in wire order (serde_json `preserve_order`), the assertions below
        // catch a renderer that forgot to sort.
        let claims = json!({
            "sub": "subject-1",
            "profile": {"name": "Ada", "login_count": 3},
            "access_token": "[redacted]",
            "groups": ["engineering", "ops"],
            "email_verified": true,
            "optional": null,
        })
        .as_object()
        .expect("claims object")
        .clone();
        let rendered = render_claims_table(&claims);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines[0], "key             value");
        // `access_token` sorts first and the server's redaction survives verbatim.
        assert!(lines[1].starts_with("access_token"), "{rendered}");
        assert!(lines[1].ends_with("[redacted]"), "{lines[1]}");
        let row_for = |key: &str| -> String {
            lines
                .iter()
                .find(|line| line.starts_with(key))
                .copied()
                .unwrap_or_default()
                .to_owned()
        };
        assert!(row_for("email_verified").ends_with("true"));
        assert!(row_for("sub").ends_with("subject-1"));
        // Composites render as compact JSON.
        assert!(row_for("groups").ends_with(r#"["engineering","ops"]"#), "{rendered}");
        assert!(row_for("profile").contains("\"login_count\":3"));
        // Nulls render as an empty cell (the row exists, the value is blank).
        assert!(row_for("optional").trim_end() == "optional", "{rendered}");
        // One row per top-level claim plus the header.
        assert_eq!(lines.len(), 7);
    }

    #[test]
    fn empty_claims_render_the_header_only() {
        assert_eq!(render_claims_table(&Map::new()), "key  value\n");
    }
}
