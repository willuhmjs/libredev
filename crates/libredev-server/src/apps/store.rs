//! The apps lane's SQL over `workspace_apps`,
//! `workspace_agent_port_shares`, and `workspace_app_statuses`.
//!
//! Every query is a literal with bound parameters; nothing user-supplied
//! reaches SQL text. Row-to-wire conversion lives with the rows so the
//! handlers stay thin. Visibility (who may open an app) is evaluated in
//! SQL, not in Rust, because it depends on rows (`workspace_app_shares`,
//! organization membership) that the handler has not loaded.

use chrono::{DateTime, Utc};
use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

use libredev_types::apps::{App, AppHealthcheck, AppOpenIn, AppSharingLevel, AppStatus};

use crate::{ApiError, AppState};

fn internal(message: impl Into<String>) -> ApiError {
    ApiError::from(libredev_common::Error::internal(message))
}

fn db_err(context: &str, error: sqlx::Error) -> ApiError {
    tracing::error!(context, %error, "apps database failure");
    match error {
        sqlx::Error::Database(database) if database.code().is_some_and(|code| code == "23505") => {
            ApiError::from(libredev_common::Error::conflict(
                "A row with these unique values already exists.",
            ))
        }
        _ => internal("apps database failure"),
    }
}

/// The pool or the crate's honest 503 shape (same funnel the workspaces
/// service uses).
pub(crate) fn pool(state: &AppState) -> Result<PgPool, ApiError> {
    state
        .db
        .clone()
        .ok_or_else(|| internal("The apps API requires a database connection."))
}

/// Agent registration input (the agent/template-declared fields). Sharing
/// level is deliberately absent: it is user configuration applied through
/// PATCH, never re-declared by the agent (spec 09 "Access control").
#[derive(Debug, Clone)]
pub(crate) struct Registration<'a> {
    pub slug: &'a str,
    pub display_name: &'a str,
    pub icon: &'a str,
    pub command: Option<&'a str>,
    pub url: Option<&'a str>,
    pub external: bool,
    pub subdomain: bool,
    pub healthcheck_url: Option<&'a str>,
    pub healthcheck_interval_ms: i64,
    pub healthcheck_threshold: i32,
    pub headers: Value,
    pub tooltip: &'a str,
    pub hidden: bool,
    pub open_in: &'a str,
}

/// User PATCH input; `None` keeps the stored value.
#[derive(Debug, Clone, Default)]
pub(crate) struct AppPatch {
    pub display_name: Option<String>,
    pub icon: Option<String>,
    pub command: Option<String>,
    pub url: Option<String>,
    pub external: Option<bool>,
    pub subdomain: Option<bool>,
    pub sharing_level: Option<AppSharingLevel>,
    pub healthcheck_url: Option<String>,
    pub healthcheck_interval_ms: Option<i64>,
    pub healthcheck_threshold: Option<i32>,
    pub tooltip: Option<String>,
    pub hidden: Option<bool>,
    pub open_in: Option<AppOpenIn>,
    /// Nested option: outer `None` keeps the stored group, `Some(None)`
    /// clears it, `Some(Some(g))` sets it.
    #[allow(clippy::option_option)] // PATCH semantics documented above
    pub display_group: Option<Option<String>>,
    /// `Some(false)` disables the app (health `disabled`); `Some(true)`
    /// re-enables it and hands health back to the agent.
    pub enabled: Option<bool>,
}

/// One `workspace_apps` row with its agent's workspace coordinates.
/// Exported (through the module root) as part of the proxy seam:
/// [`ResolvedRef`](crate::apps::ResolvedRef) hands one to the proxy lane.
#[derive(sqlx::FromRow, Debug, Clone)]
#[allow(clippy::struct_field_names)] // fields mirror the workspace_apps column names
#[allow(clippy::struct_excessive_bools)] // share/visibility flag columns, one bool each
pub struct AppRow {
    pub id: Uuid,
    pub agent_id: Uuid,
    pub slug: String,
    pub display_name: String,
    pub icon: String,
    pub command: String,
    pub url: String,
    pub external: bool,
    pub subdomain: bool,
    pub sharing_level: String,
    pub healthcheck_url: String,
    pub healthcheck_interval_secs: f64,
    pub healthcheck_threshold: i32,
    pub tooltip: String,
    pub hidden: bool,
    pub open_in: String,
    pub health: String,
    pub display_group: Option<String>,
    pub workspace_id: Uuid,
    pub owner_id: Uuid,
    pub organization_id: Uuid,
    /// Current template cap for app and port sharing decisions.
    pub max_port_share_level: String,
    pub workspace_name: String,
    pub owner_name: String,
    pub agent_name: String,
    pub agent_live: bool,
}

/// SELECT list for every app read; column names must match [`AppRow`]'s
/// fields. Joins are named by [`APP_JOINS`].
const APP_COLS: &str = "a.id, a.agent_id, a.slug, a.display_name, a.icon, a.command, a.url, \
    a.external, a.subdomain, a.sharing_level, a.healthcheck_url, \
    EXTRACT(EPOCH FROM a.healthcheck_interval)::float8 AS healthcheck_interval_secs, \
    a.healthcheck_threshold, a.tooltip, a.hidden, a.open_in, a.health, a.display_group, \
    w.id AS workspace_id, w.owner_id, w.organization_id, \
    t.max_port_sharing_level::text AS max_port_share_level, \
    w.name AS workspace_name, u.username AS owner_name, ag.name AS agent_name, \
    (ag.first_connected_at IS NOT NULL AND ag.disconnected_at IS NULL) AS agent_live";

/// The join chain shared by every app read. The `users` join is only used
/// by the username-keyed resolve predicate but stays in the shared chain
/// so every query reads the same row shape.
const APP_JOINS: &str = "JOIN workspace_agents ag ON ag.id = a.agent_id AND ag.deleted_at IS NULL \
    JOIN workspace_resources r ON r.id = ag.resource_id \
    JOIN workspace_builds wb ON wb.job_id = r.job_id \
    JOIN workspaces w ON w.id = wb.workspace_id AND w.deleted_at IS NULL \
    JOIN users u ON u.id = w.owner_id \
    JOIN templates t ON t.id = w.template_id";

/// Restrict the joined build to the workspace's latest one, so apps,
/// workspace coordinates, and liveness all describe what is running now.
const LATEST_BUILD: &str = "AND wb.build_number = \
    (SELECT MAX(b2.build_number) FROM workspace_builds b2 WHERE b2.workspace_id = w.id)";

/// Decode a stored `snake_case` enum string onto the wire enum, falling back
/// to the enum's `Unknown` for values newer than this build.
fn wire<T: serde::de::DeserializeOwned>(raw: &str) -> T {
    serde_json::from_value(Value::String(raw.to_owned()))
        .unwrap_or_else(|_| serde_json::from_str("\"unknown\"").expect("\"unknown\" decodes"))
}

/// True when `slug` is the numeric port shape (`{digits}{s?}`) that the
/// wildcard grammar reserves for port apps — the same test the host parser
/// applies to leftmost labels ([`super::subdomain`]).
fn is_port_slug(slug: &str) -> bool {
    let digits = slug.strip_suffix('s').unwrap_or(slug);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// The leftmost wildcard label for a subdomain app (spec 22 §3.7): slug
/// apps take `{slug}--{workspace}--{owner}`; numeric-port apps take the
/// port shape `{port}{s?}--{agent}--{workspace}--{owner}`, which the proxy
/// resolves through the port-share model. Returns `None` when the label
/// would exceed the 63-byte DNS label limit — a host nobody can resolve
/// is worse than no subdomain link, and the dashboard falls back.
fn subdomain_label(slug: &str, agent: &str, workspace: &str, owner: &str) -> Option<String> {
    let label = if is_port_slug(slug) {
        format!("{slug}--{agent}--{workspace}--{owner}")
    } else {
        format!("{slug}--{workspace}--{owner}")
    };
    (label.len() <= 63).then_some(label)
}

impl AppRow {
    /// Whether a specific effective sharing level is within the template cap.
    pub(crate) fn cap_allows_level(&self, level: AppSharingLevel) -> bool {
        let cap: AppSharingLevel = wire(&self.max_port_share_level);
        level.allowed_by_max(cap)
    }

    /// Whether the app's current sharing level is within the template cap.
    pub(crate) fn cap_allows(&self) -> bool {
        let level: AppSharingLevel = wire(&self.sharing_level);
        self.cap_allows_level(level)
    }

    /// Convert to the wire DTO. The live status list is merged separately
    /// from `workspace_app_statuses` by the callers that surface it.
    #[must_use]
    pub(crate) fn to_app(&self) -> App {
        let healthcheck = (!self.healthcheck_url.is_empty()).then(|| AppHealthcheck {
            url: self.healthcheck_url.clone(),
            interval_ms: libredev_common::numbers::f64_to_i64_saturating(
                self.healthcheck_interval_secs * 1000.0,
            ),
            threshold: self.healthcheck_threshold,
        });
        App {
            id: self.id,
            slug: self.slug.clone(),
            url: (!self.url.is_empty()).then(|| self.url.clone()),
            external: self.external,
            display_name: self.display_name.clone(),
            command: (!self.command.is_empty()).then(|| self.command.clone()),
            icon: self.icon.clone(),
            subdomain: self.subdomain,
            // The full wildcard hostname needs the deployment's wildcard
            // zone; this is the leftmost label of `{label}.{zone}`, exactly
            // the shape [`super::subdomain::parse_app_host`] accepts. The
            // dashboard composes the link from it plus `/regions`
            // `wildcard_hostname`.
            subdomain_name: self
                .subdomain
                .then(|| {
                    subdomain_label(
                        &self.slug,
                        &self.agent_name,
                        &self.workspace_name,
                        &self.owner_name,
                    )
                })
                .flatten(),
            sharing_level: wire(&self.sharing_level),
            healthcheck,
            health: wire(&self.health),
            group: self.display_group.clone(),
            hidden: self.hidden,
            open_in: wire(&self.open_in),
            tooltip: self.tooltip.clone(),
            statuses: Vec::new(),
        }
    }
}

/// The agent's workspace coordinates (the same join the terminal dial
/// facts use; liveness and display fields ride on [`AppRow`] instead).
#[derive(sqlx::FromRow, Debug, Clone)]
#[allow(clippy::struct_field_names)] // fields mirror the owner-scope column names
pub(crate) struct AgentFacts {
    pub workspace_id: Uuid,
    pub owner_id: Uuid,
    pub organization_id: Uuid,
    pub max_port_share_level: String,
}

impl AgentFacts {
    pub(crate) fn cap_allows(&self, level: AppSharingLevel) -> bool {
        let cap: AppSharingLevel = wire(&self.max_port_share_level);
        level.allowed_by_max(cap)
    }
}

pub(crate) async fn agent_facts(
    db: &PgPool,
    agent_id: Uuid,
) -> Result<Option<AgentFacts>, ApiError> {
    let sql = "SELECT w.id AS workspace_id, w.owner_id, w.organization_id, \
                      t.max_port_sharing_level::text AS max_port_share_level \
         FROM workspace_agents a \
         JOIN workspace_resources r ON r.id = a.resource_id \
         JOIN workspace_builds wb ON wb.job_id = r.job_id \
         JOIN workspaces w ON w.id = wb.workspace_id AND w.deleted_at IS NULL \
         JOIN templates t ON t.id = w.template_id \
         WHERE a.id = $1 AND a.deleted_at IS NULL";
    sqlx::query_as::<_, AgentFacts>(sql)
        .bind(agent_id)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:agent_facts", error))
}

/// Insert-or-refresh the agent-declared fields of an app, then re-read the
/// row with its workspace coordinates ([`get_app`]). `sharing_level` is
/// never written here: the column default (`owner`) applies on first
/// insert and later registration never overwrites it, because sharing is
/// user configuration applied via PATCH and a re-register must not
/// silently widen or narrow it (spec 09 "Access control"). The schema has
/// no foreign keys, so the caller must have verified the agent via
/// [`agent_facts`] first.
pub(crate) async fn upsert_app(
    db: &PgPool,
    agent_id: Uuid,
    registration: &Registration<'_>,
) -> Result<Option<AppRow>, ApiError> {
    let sql = "INSERT INTO workspace_apps \
         (agent_id, slug, display_name, icon, command, url, external, subdomain, \
          healthcheck_url, healthcheck_interval, healthcheck_threshold, headers, tooltip, \
          hidden, open_in) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, \
                 make_interval(secs => $10::double precision / 1000.0), $11, $12, $13, $14, $15) \
         ON CONFLICT (agent_id, slug) WHERE deleted_at IS NULL DO UPDATE SET \
            display_name = EXCLUDED.display_name, \
            icon = EXCLUDED.icon, \
            command = EXCLUDED.command, \
            url = EXCLUDED.url, \
            external = EXCLUDED.external, \
            subdomain = EXCLUDED.subdomain, \
            healthcheck_url = EXCLUDED.healthcheck_url, \
            healthcheck_interval = EXCLUDED.healthcheck_interval, \
            healthcheck_threshold = EXCLUDED.healthcheck_threshold, \
            headers = EXCLUDED.headers, \
            tooltip = EXCLUDED.tooltip, \
            hidden = EXCLUDED.hidden, \
            open_in = EXCLUDED.open_in, \
            error = '', \
            updated_at = now()";
    sqlx::query(sql)
        .bind(agent_id)
        .bind(registration.slug)
        .bind(registration.display_name)
        .bind(registration.icon)
        .bind(registration.command.unwrap_or(""))
        .bind(registration.url.unwrap_or(""))
        .bind(registration.external)
        .bind(registration.subdomain)
        .bind(registration.healthcheck_url.unwrap_or(""))
        .bind(registration.healthcheck_interval_ms)
        .bind(registration.healthcheck_threshold)
        .bind(&registration.headers)
        .bind(registration.tooltip)
        .bind(registration.hidden)
        .bind(registration.open_in)
        .execute(db)
        .await
        .map_err(|error| db_err("apps:upsert_app", error))?;
    get_app(db, agent_id, registration.slug).await
}

pub(crate) async fn get_app(
    db: &PgPool,
    agent_id: Uuid,
    slug: &str,
) -> Result<Option<AppRow>, ApiError> {
    let sql = format!(
        "SELECT {APP_COLS} FROM workspace_apps AS a {APP_JOINS} \
         WHERE a.agent_id = $1 AND a.slug = $2 AND a.deleted_at IS NULL {LATEST_BUILD}"
    );
    sqlx::query_as::<_, AppRow>(sqlx::AssertSqlSafe(sql))
        .bind(agent_id)
        .bind(slug)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:get_app", error))
}

/// The sharing/share visibility predicate, shared by the list and the
/// host-facing resolve. `$CALLER` is the viewer's user id and may be NULL
/// for anonymous hosts: `public` apps admit anyone, `authenticated` and
/// `organization` apps require an identified viewer, `owner` (and every
/// non-subdomain app) only admits the workspace owner or an explicit
/// share. The whole expression is COALESCE-wrapped so the boolean column
/// is never NULL.
const CAN_READ: &str = "COALESCE(w.owner_id = $CALLER \
    OR (a.subdomain AND CASE a.sharing_level \
          WHEN 'public' THEN true \
          WHEN 'authenticated' THEN $CALLER::uuid IS NOT NULL \
          WHEN 'organization' THEN EXISTS ( \
              SELECT 1 FROM organization_members om \
              WHERE om.organization_id = w.organization_id AND om.user_id = $CALLER) \
          ELSE false END) \
    OR EXISTS ( \
        SELECT 1 FROM workspace_app_shares s \
        WHERE s.app_id = a.id AND s.deleted_at IS NULL \
          AND (s.user_id = $CALLER OR s.group_id IN ( \
              SELECT gm.group_id FROM group_members gm WHERE gm.user_id = $CALLER)) \
          AND (s.expires_at IS NULL OR s.expires_at > now())), false)";

/// List the apps of an agent as visible to `caller`: the workspace owner
/// sees everything; everyone else sees subdomain apps whose sharing level
/// (or an explicit share) admits them.
pub(crate) async fn list_visible_apps(
    db: &PgPool,
    agent_id: Uuid,
    caller: Uuid,
) -> Result<Vec<AppRow>, ApiError> {
    // Constant SQL fragment (SCREAMING_SNAKE marks it interpolation-safe
    // for the spec 18 SQL-builder gate).
    #[allow(non_snake_case)]
    let CAN_READ_SQL = CAN_READ.replace("$CALLER", "$2");
    let sql = format!(
        "SELECT {APP_COLS}, {CAN_READ_SQL} AS can_read \
         FROM workspace_apps AS a {APP_JOINS} \
         WHERE a.agent_id = $1 AND a.deleted_at IS NULL {LATEST_BUILD} AND {CAN_READ_SQL} \
         ORDER BY a.display_order, lower(a.display_name)"
    );
    sqlx::query_as::<_, AppRow>(sqlx::AssertSqlSafe(sql))
        .bind(agent_id)
        .bind(caller)
        .fetch_all(db)
        .await
        .map_err(|error| db_err("apps:list_visible_apps", error))
}

/// Maximum UTF-8 byte length of an app-status message after normalization.
pub(crate) const APP_STATUS_MESSAGE_MAX_BYTES: usize = 160;

/// Unicode formatting and private-use characters are not useful in a status
/// message and can disguise its contents. `char::is_control` handles C0/C1
/// controls; these ranges cover common formatting characters without
/// excluding printable non-ASCII text.
fn is_non_printable_status_character(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{00ad}'
                | '\u{061c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e000}'..='\u{f8ff}'
                | '\u{f0000}'..='\u{ffffd}'
                | '\u{100000}'..='\u{10fffd}'
        )
}

/// Skip a CSI sequence after its introducer. The final byte is in `@..~`;
/// malformed unterminated sequences consume the remainder so their payload
/// cannot be mistaken for message text.
fn skip_csi(characters: &[char], mut index: usize) -> usize {
    while index < characters.len() {
        let character = characters[index];
        index += 1;
        if ('@'..='~').contains(&character) {
            break;
        }
    }
    index
}

/// Skip an OSC/DCS-style string, including its BEL or ST terminator.
fn skip_ansi_string(characters: &[char], mut index: usize, bell_terminates: bool) -> usize {
    while index < characters.len() {
        match characters[index] {
            '\u{0007}' if bell_terminates => return index + 1,
            '\u{009c}' => return index + 1,
            '\u{001b}' if characters.get(index + 1) == Some(&'\\') => return index + 2,
            _ => index += 1,
        }
    }
    index
}

/// Skip an ESC-prefixed escape sequence. In addition to CSI and string
/// sequences, consume intermediate bytes and the final byte (for example,
/// the charset sequence `ESC ( B`).
fn skip_escape(characters: &[char], start: usize) -> usize {
    let Some(introducer) = characters.get(start + 1).copied() else {
        return start + 1;
    };
    match introducer {
        '[' => skip_csi(characters, start + 2),
        ']' => skip_ansi_string(characters, start + 2, true),
        'P' | 'X' | '^' | '_' => skip_ansi_string(characters, start + 2, false),
        _ => {
            let mut index = start + 1;
            while index < characters.len() && (' '..='/').contains(&characters[index]) {
                index += 1;
            }
            if index < characters.len() {
                index += 1;
            }
            index
        }
    }
}

/// Return the end of a tag-like markup construct, or `None` when `<` is
/// ordinary text (for example, `1 < 2`). Unterminated tag-like constructs
/// consume the remainder rather than leaking markup into the projection.
fn markup_end(characters: &[char], start: usize) -> Option<usize> {
    if characters.get(start) != Some(&'<') {
        return None;
    }
    let Some(next) = characters.get(start + 1).copied() else {
        return None;
    };
    if !(next.is_ascii_alphabetic() || matches!(next, '/' | '!' | '?')) {
        return None;
    }

    // Comments can contain `>`; find their actual `-->` terminator.
    if next == '!'
        && characters.get(start + 2) == Some(&'-')
        && characters.get(start + 3) == Some(&'-')
    {
        let mut index = start + 4;
        while index + 2 < characters.len() {
            if characters[index] == '-'
                && characters[index + 1] == '-'
                && characters[index + 2] == '>'
            {
                return Some(index + 3);
            }
            index += 1;
        }
        return Some(characters.len());
    }

    let mut quote = None;
    let mut index = start + 1;
    while index < characters.len() {
        let character = characters[index];
        if let Some(delimiter) = quote {
            if character == delimiter {
                quote = None;
            }
        } else {
            match character {
                '\'' | '"' => quote = Some(character),
                '>' => return Some(index + 1),
                _ => {}
            }
        }
        index += 1;
    }
    Some(characters.len())
}

/// Remove tag-like markup and ANSI escape sequences before the message is
/// normalized. Both 7-bit ESC and common 8-bit C1 introducers are handled.
fn strip_status_markup_and_ansi(raw: &str) -> String {
    let characters: Vec<char> = raw.chars().collect();
    let mut output = String::with_capacity(raw.len());
    let mut index = 0;
    while index < characters.len() {
        let character = characters[index];
        if character == '\u{001b}' {
            index = skip_escape(&characters, index);
            continue;
        }
        if character == '\u{009b}' {
            index = skip_csi(&characters, index + 1);
            continue;
        }
        if character == '\u{009d}' {
            index = skip_ansi_string(&characters, index + 1, true);
            continue;
        }
        if matches!(character, '\u{0090}' | '\u{0098}' | '\u{009e}' | '\u{009f}') {
            index = skip_ansi_string(&characters, index + 1, false);
            continue;
        }
        if character == '<'
            && let Some(end) = markup_end(&characters, index)
        {
            index = end;
            continue;
        }
        output.push(character);
        index += 1;
    }
    output
}

/// Normalize an agent-supplied status message to printable, single-line
/// plain text and clip it to 160 UTF-8 bytes without splitting a codepoint.
/// Whitespace and controls become one separator; formatting characters are
/// removed. Truncation happens after normalization so the stored bound is
/// enforced on the actual value, not on the untrusted input.
pub(crate) fn sanitize_app_status_message(raw: &str) -> String {
    let plain = strip_status_markup_and_ansi(raw);
    let mut normalized = String::with_capacity(plain.len());
    let mut pending_space = false;
    for character in plain.chars() {
        if character.is_whitespace() || character.is_control() {
            if !normalized.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if is_non_printable_status_character(character) {
            continue;
        }
        if pending_space {
            normalized.push(' ');
            pending_space = false;
        }
        normalized.push(character);
    }

    if normalized.len() <= APP_STATUS_MESSAGE_MAX_BYTES {
        return normalized;
    }
    let mut end = APP_STATUS_MESSAGE_MAX_BYTES;
    while !normalized.is_char_boundary(end) {
        end -= 1;
    }
    normalized[..end].trim_end().to_owned()
}

/// Validate a status URI independently of the message. Raw whitespace and
/// control/formatting characters are refused; `url::Url` supplies actual URI
/// parsing and normalizes scheme case for the allow-list check. The original
/// valid spelling is retained, including a mixed-case scheme.
pub(crate) fn sanitize_app_status_uri(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.chars().any(|character| {
            character.is_whitespace() || is_non_printable_status_character(character)
        })
    {
        return None;
    }
    let parsed = url::Url::parse(raw).ok()?;
    if !matches!(parsed.scheme(), "http" | "https" | "file") {
        return None;
    }
    Some(raw.to_owned())
}

/// Prepare a status transition after its state vocabulary has been checked.
/// The validated state is carried through unchanged; a refused URI is
/// represented by `None` and does not turn the transition into an error.
pub(crate) fn sanitize_app_status_transition<'a>(
    state: &'a str,
    message: &str,
    uri: Option<&str>,
) -> (&'a str, String, Option<String>) {
    (
        state,
        sanitize_app_status_message(message),
        uri.and_then(sanitize_app_status_uri),
    )
}

/// Apply the ingestion policy to stored values as well, so old rows and
/// out-of-band writers cannot bypass the wire projection's safety checks.
fn sanitize_app_status_projection(message: &str, uri: &str) -> (String, String) {
    (
        sanitize_app_status_message(message),
        sanitize_app_status_uri(uri).unwrap_or_default(),
    )
}

/// The newest status row per app of an agent (spec 16 `App.statuses`
/// surfaces at most the current state per app).
pub(crate) async fn latest_statuses(
    db: &PgPool,
    agent_id: Uuid,
) -> Result<Vec<AppStatus>, ApiError> {
    #[derive(sqlx::FromRow)]
    struct StatusRow {
        id: Uuid,
        workspace_id: Uuid,
        agent_id: Uuid,
        app_id: Uuid,
        state: String,
        message: String,
        uri: String,
        created_at: DateTime<Utc>,
    }
    let sql = "SELECT DISTINCT ON (app_id) id, workspace_id, agent_id, app_id, state, message, \
               COALESCE(uri, '') AS uri, created_at \
               FROM workspace_app_statuses WHERE agent_id = $1 ORDER BY app_id, created_at DESC";
    sqlx::query_as::<_, StatusRow>(sql)
        .bind(agent_id)
        .fetch_all(db)
        .await
        .map(|rows| {
            rows.into_iter()
                .map(|row| {
                    // Reapply the same policy on read so legacy rows and any
                    // out-of-band writer cannot expose unsafe status text or
                    // a disallowed link scheme.
                    let (message, uri) = sanitize_app_status_projection(&row.message, &row.uri);
                    AppStatus {
                        id: row.id.as_hyphenated().to_string(),
                        created_at: row.created_at,
                        workspace_id: row.workspace_id,
                        agent_id: row.agent_id,
                        app_id: row.app_id,
                        state: wire(&row.state),
                        message,
                        uri,
                    }
                })
                .collect()
        })
        .map_err(|error| db_err("apps:latest_statuses", error))
}

/// PATCH an app (the user-managed fields plus enable/disable). The row is
/// read first by the handler (404/visibility), so this write applies the
/// merged values unconditionally.
pub(crate) async fn patch_app(
    db: &PgPool,
    agent_id: Uuid,
    slug: &str,
    patch: &AppPatch,
) -> Result<Option<AppRow>, ApiError> {
    let health = match patch.enabled {
        Some(false) => "disabled",
        Some(true) => "initializing",
        None => "unchanged",
    };
    let sharing = patch.sharing_level.map(|level| level.to_string());
    let open_in = patch.open_in.map(|open| open.to_string());
    let sql = "UPDATE workspace_apps AS a SET \
            display_name = COALESCE($3, display_name), \
            icon = COALESCE($4, icon), \
            command = COALESCE($5, command), \
            url = COALESCE($6, url), \
            external = COALESCE($7, external), \
            subdomain = COALESCE($8, subdomain), \
            sharing_level = COALESCE($9, sharing_level), \
            healthcheck_url = COALESCE($10, healthcheck_url), \
            healthcheck_interval = COALESCE( \
                make_interval(secs => $11::double precision / 1000.0), healthcheck_interval), \
            healthcheck_threshold = COALESCE($12, healthcheck_threshold), \
            tooltip = COALESCE($13, tooltip), \
            hidden = COALESCE($14, hidden), \
            open_in = COALESCE($15, open_in), \
            display_group = CASE WHEN $17 THEN $18 ELSE display_group END, \
            health = CASE WHEN $16 = 'unchanged' THEN health ELSE $16 END, \
            updated_at = now() \
         WHERE a.agent_id = $1 AND a.slug = $2 AND a.deleted_at IS NULL \
         RETURNING id";
    let updated: Option<(Uuid,)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(agent_id)
        .bind(slug)
        .bind(patch.display_name.as_deref())
        .bind(patch.icon.as_deref())
        .bind(patch.command.as_deref())
        .bind(patch.url.as_deref())
        .bind(patch.external)
        .bind(patch.subdomain)
        .bind(sharing.as_deref())
        .bind(patch.healthcheck_url.as_deref())
        .bind(patch.healthcheck_interval_ms)
        .bind(patch.healthcheck_threshold)
        .bind(patch.tooltip.as_deref())
        .bind(patch.hidden)
        .bind(open_in.as_deref())
        .bind(health)
        .bind(patch.display_group.is_some())
        .bind(patch.display_group.as_ref().map(Option::as_deref))
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:patch_app", error))?;
    match updated {
        Some((_,)) => get_app(db, agent_id, slug).await,
        None => Ok(None),
    }
}

/// Soft-delete an app row (the unique index keeps the slug available for a
/// later re-registration).
pub(crate) async fn delete_app(db: &PgPool, agent_id: Uuid, slug: &str) -> Result<bool, ApiError> {
    let sql = "UPDATE workspace_apps SET deleted_at = now() \
               WHERE agent_id = $1 AND slug = $2 AND deleted_at IS NULL RETURNING id";
    let row: Option<(Uuid,)> = sqlx::query_as(sql)
        .bind(agent_id)
        .bind(slug)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:delete_app", error))?;
    Ok(row.is_some())
}

/// A subdomain app resolved from wildcard-host labels, with the caller's
/// visibility verdict and the coordinates the proxy dials against.
#[derive(Debug, Clone)]
pub struct ResolvedApp {
    pub app: AppRow,
    /// Whether the caller's identity satisfies the app's sharing level (or
    /// an explicit share). Computed in SQL by [`CAN_READ`].
    pub can_read: bool,
}

pub(crate) async fn resolve_by_slug(
    db: &PgPool,
    owner_username: &str,
    workspace_name: &str,
    agent: Option<&str>,
    slug: &str,
    caller: Option<Uuid>,
) -> Result<Option<ResolvedApp>, ApiError> {
    #[derive(sqlx::FromRow)]
    struct Flagged {
        #[sqlx(flatten)]
        row: AppRow,
        can_read: bool,
    }
    // Constant SQL fragment (SCREAMING_SNAKE marks it interpolation-safe
    // for the spec 18 SQL-builder gate).
    #[allow(non_snake_case)]
    let CAN_READ_SELECT = CAN_READ.replace("$CALLER", "$5");
    // The path grammar's optional `.{agent}` segment pins which agent's
    // app answers when a workspace has more than one.
    let sql = format!(
        "SELECT {APP_COLS}, {CAN_READ_SELECT} AS can_read \
         FROM workspace_apps AS a {APP_JOINS} \
         WHERE lower(u.username) = lower($1) AND lower(w.name) = lower($2) AND a.slug = $4 \
           AND ($3::text IS NULL OR lower(ag.name) = lower($3)) \
           AND a.deleted_at IS NULL {LATEST_BUILD}"
    );
    sqlx::query_as::<_, Flagged>(sqlx::AssertSqlSafe(sql))
        .bind(owner_username)
        .bind(workspace_name)
        .bind(agent)
        .bind(slug)
        .bind(caller)
        .fetch_optional(db)
        .await
        .map(|flagged| {
            flagged.map(|flagged| ResolvedApp {
                app: flagged.row,
                can_read: flagged.can_read,
            })
        })
        .map_err(|error| db_err("apps:resolve_by_slug", error))
}

/// One `workspace_agent_port_shares` row with the coordinates needed to
/// enforce its share level for a specific caller and to dial the shared
/// port: the agent row of the workspace's *latest* build (shares naming an
/// agent that no longer exists in the current build resolve to nothing)
/// plus its liveness.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct PortShareRow {
    pub workspace_id: Uuid,
    pub owner_id: Uuid,
    pub organization_id: Uuid,
    pub share_level: String,
    /// Current template cap, read with the share on every proxy open.
    pub max_port_share_level: String,
    pub agent_id: Uuid,
    pub agent_live: bool,
}

impl PortShareRow {
    /// Whether the resolved level is within the template's current cap.
    /// Unknown stored values fail closed.
    pub(crate) fn cap_allows(&self) -> bool {
        let level: AppSharingLevel = wire(&self.share_level);
        let cap: AppSharingLevel = wire(&self.max_port_share_level);
        level.allowed_by_max(cap)
    }
}

/// Resolve `{port}{s?}--{agent}--{workspace}--{owner}` host labels to a port
/// share. A missing row is the implicit `owner` share, just like an unshared
/// listening port in the app request model. The row also carries the current
/// template cap so callers can deny stale over-cap rows before minting or dialing.
pub(crate) async fn resolve_port_share(
    db: &PgPool,
    owner_username: &str,
    workspace_name: &str,
    agent_name: &str,
    port: i32,
) -> Result<Option<PortShareRow>, ApiError> {
    let sql = "SELECT w.id AS workspace_id, w.owner_id, w.organization_id, \
         COALESCE(ps.share_level::text, 'owner') AS share_level, \
         t.max_port_sharing_level::text AS max_port_share_level, \
         ag.id AS agent_id, \
         (ag.first_connected_at IS NOT NULL AND ag.disconnected_at IS NULL) AS agent_live \
         FROM workspace_agents ag \
         JOIN workspace_resources r ON r.id = ag.resource_id \
         JOIN workspace_builds wb ON wb.job_id = r.job_id \
         JOIN workspaces w ON w.id = wb.workspace_id AND w.deleted_at IS NULL \
         JOIN users u ON u.id = w.owner_id \
         JOIN templates t ON t.id = w.template_id \
         LEFT JOIN workspace_agent_port_shares ps \
           ON ps.workspace_id = w.id AND ps.agent_name = ag.name AND ps.port = $4 \
         WHERE lower(u.username) = lower($1) AND lower(w.name) = lower($2) \
           AND ag.deleted_at IS NULL AND lower(ag.name) = lower($3) \
           AND wb.build_number = (SELECT MAX(b2.build_number) FROM workspace_builds b2 \
                                  WHERE b2.workspace_id = w.id)";
    sqlx::query_as::<_, PortShareRow>(sql)
        .bind(owner_username)
        .bind(workspace_name)
        .bind(agent_name)
        .bind(port)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:resolve_port_share", error))
}

/// True when `user` belongs to `organization` (the gate for
/// organization-level app and port sharing).
pub(crate) async fn is_org_member(
    db: &PgPool,
    organization_id: Uuid,
    user: Uuid,
) -> Result<bool, ApiError> {
    let sql = "SELECT true FROM organization_members WHERE organization_id = $1 AND user_id = $2";
    sqlx::query(sql)
        .bind(organization_id)
        .bind(user)
        .fetch_optional(db)
        .await
        .map(|row| row.is_some())
        .map_err(|error| db_err("apps:is_org_member", error))
}

/// Workspace coordinates needed to authorize port-share management.
#[derive(sqlx::FromRow, Debug, Clone)]
pub(crate) struct WorkspaceFacts {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub organization_id: Uuid,
    pub max_port_share_level: String,
}

impl WorkspaceFacts {
    pub(crate) fn cap_allows(&self, level: AppSharingLevel) -> bool {
        let cap: AppSharingLevel = wire(&self.max_port_share_level);
        level.allowed_by_max(cap)
    }
}

/// True when an agent named `agent_name` exists in the workspace's
/// *latest* build (the check that keeps port shares from naming foreign
/// or stale agents: a share must name something a dialer can reach now).
pub(crate) async fn agent_in_workspace(
    db: &PgPool,
    workspace_id: Uuid,
    agent_name: &str,
) -> Result<bool, ApiError> {
    let sql = "SELECT true FROM workspace_agents ag \
               JOIN workspace_resources r ON r.id = ag.resource_id \
               JOIN workspace_builds wb ON wb.job_id = r.job_id \
               WHERE wb.workspace_id = $1 AND ag.name = $2 AND ag.deleted_at IS NULL \
                 AND wb.build_number = (SELECT MAX(b2.build_number) FROM workspace_builds b2 \
                                        WHERE b2.workspace_id = $1)";
    sqlx::query(sql)
        .bind(workspace_id)
        .bind(agent_name)
        .fetch_optional(db)
        .await
        .map(|row| row.is_some())
        .map_err(|error| db_err("apps:agent_in_workspace", error))
}

pub(crate) async fn workspace_facts(
    db: &PgPool,
    workspace_id: Uuid,
) -> Result<Option<WorkspaceFacts>, ApiError> {
    let sql = "SELECT w.id, w.name, w.owner_id, w.organization_id, \
                      t.max_port_sharing_level::text AS max_port_share_level \
               FROM workspaces w \
               JOIN templates t ON t.id = w.template_id \
               WHERE w.id = $1 AND w.deleted_at IS NULL";
    sqlx::query_as::<_, WorkspaceFacts>(sql)
        .bind(workspace_id)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:workspace_facts", error))
}

/// The wire shape of a port share (libredev-types has no `PortShare` DTO;
/// recorded in HANDOFFS for the types lane).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PortShareView {
    pub workspace_id: Uuid,
    pub agent_name: String,
    pub port: i32,
    pub share_level: AppSharingLevel,
    pub protocol: String,
}

#[derive(sqlx::FromRow)]
struct PortShareStoreRow {
    workspace_id: Uuid,
    agent_name: String,
    port: i32,
    share_level: String,
    protocol: String,
}

impl PortShareStoreRow {
    fn to_view(&self) -> PortShareView {
        PortShareView {
            workspace_id: self.workspace_id,
            agent_name: self.agent_name.clone(),
            port: self.port,
            share_level: wire(&self.share_level),
            protocol: self.protocol.clone(),
        }
    }
}

pub(crate) async fn list_port_shares(
    db: &PgPool,
    workspace_id: Uuid,
) -> Result<Vec<PortShareView>, ApiError> {
    let sql = "SELECT workspace_id, agent_name, port, share_level::text AS share_level, protocol \
               FROM workspace_agent_port_shares WHERE workspace_id = $1 \
               ORDER BY agent_name, port";
    sqlx::query_as::<_, PortShareStoreRow>(sql)
        .bind(workspace_id)
        .fetch_all(db)
        .await
        .map(|rows| rows.iter().map(PortShareStoreRow::to_view).collect())
        .map_err(|error| db_err("apps:list_port_shares", error))
}

/// Insert-or-replace one share. `agent_name` must belong to the workspace
/// (checked by the caller against `workspace_facts` + the agent store).
pub(crate) async fn upsert_port_share(
    db: &PgPool,
    workspace_id: Uuid,
    agent_name: &str,
    port: i32,
    share_level: AppSharingLevel,
    protocol: &str,
) -> Result<PortShareView, ApiError> {
    let sql = "INSERT INTO workspace_agent_port_shares \
               (workspace_id, agent_name, port, share_level, protocol) \
               VALUES ($1, $2, $3, $4::app_sharing_level, $5) \
               ON CONFLICT (workspace_id, agent_name, port) DO UPDATE SET \
                 share_level = EXCLUDED.share_level, protocol = EXCLUDED.protocol \
               RETURNING workspace_id, agent_name, port, share_level::text AS share_level, protocol";
    let row = sqlx::query_as::<_, PortShareStoreRow>(sql)
        .bind(workspace_id)
        .bind(agent_name)
        .bind(port)
        .bind(share_level.to_string())
        .bind(protocol)
        .fetch_one(db)
        .await
        .map_err(|error| db_err("apps:upsert_port_share", error))?;
    Ok(row.to_view())
}

pub(crate) async fn delete_port_share(
    db: &PgPool,
    workspace_id: Uuid,
    agent_name: &str,
    port: i32,
) -> Result<Option<PortShareView>, ApiError> {
    let sql = "DELETE FROM workspace_agent_port_shares \
               WHERE workspace_id = $1 AND agent_name = $2 AND port = $3 \
               RETURNING workspace_id, agent_name, port, share_level::text AS share_level, protocol";
    let row = sqlx::query_as::<_, PortShareStoreRow>(sql)
        .bind(workspace_id)
        .bind(agent_name)
        .bind(port)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:delete_port_share", error))?;
    Ok(row.as_ref().map(PortShareStoreRow::to_view))
}

/// Read the newest state for one agent-owned app before inserting its next
/// transition. The agent/app predicate keeps another tenant's history from
/// steering the workspace-activity decision; ordering matches
/// [`latest_statuses`] so both paths agree on the current row.
pub(crate) async fn previous_app_status_state(
    db: &PgPool,
    agent_id: Uuid,
    app_id: Uuid,
) -> Result<Option<String>, ApiError> {
    let sql = "SELECT state FROM workspace_app_statuses \
               WHERE agent_id = $1 AND app_id = $2 \
               ORDER BY created_at DESC LIMIT 1";
    sqlx::query_scalar(sql)
        .bind(agent_id)
        .bind(app_id)
        .fetch_optional(db)
        .await
        .map_err(|error| db_err("apps:previous_app_status_state", error))
}

/// Record one app status transition reported by the agent
/// (`POST /api/v1/agent/app-status`). `latest_statuses` surfaces only the
/// newest row per app; the handler separately reads the previous state to
/// recognize transitions away from `working`. `state` must already be
/// validated against the `AppStatusState` vocabulary.
pub(crate) async fn insert_app_status(
    db: &PgPool,
    workspace_id: Uuid,
    agent_id: Uuid,
    app_id: Uuid,
    state: &str,
    message: &str,
    uri: Option<&str>,
) -> Result<(), ApiError> {
    // Keep the store boundary safe for other callers as well as the HTTP
    // handler. URI refusal only clears `uri`; the state/message row is still
    // inserted.
    let (state, message, uri) = sanitize_app_status_transition(state, message, uri);
    let sql = "INSERT INTO workspace_app_statuses \
               (agent_id, app_id, workspace_id, state, message, uri) \
               VALUES ($1, $2, $3, $4, $5, $6)";
    sqlx::query(sql)
        .bind(agent_id)
        .bind(app_id)
        .bind(workspace_id)
        .bind(state)
        .bind(message)
        .bind(uri)
        .execute(db)
        .await
        .map_err(|error| db_err("apps:insert_app_status", error))?;
    Ok(())
}

/// True when an app row belongs to `agent_id` (the agent-scoped status
/// report's existence check; foreign or deleted apps read as not-found).
pub(crate) async fn app_owned_by_agent(
    db: &PgPool,
    agent_id: Uuid,
    app_id: Uuid,
) -> Result<bool, ApiError> {
    let sql =
        "SELECT true FROM workspace_apps WHERE id = $1 AND agent_id = $2 AND deleted_at IS NULL";
    sqlx::query(sql)
        .bind(app_id)
        .bind(agent_id)
        .fetch_optional(db)
        .await
        .map(|row| row.is_some())
        .map_err(|error| db_err("apps:app_owned_by_agent", error))
}

/// How long a live proxied connection may go without a heartbeat before the
/// next sweep declares its serving proxy dead. Comfortably wider than the
/// serve path's heartbeat interval so a busy-but-alive session is never
/// mistaken for a crashed proxy.
pub(crate) const APP_SESSION_STALE_AFTER_SECONDS: i32 = 300;

/// One proxied app session recorded in `workspace_app_stats`. Each
/// dial-through request opens one row (`requests` is 1); live connections
/// refresh `last_heartbeat_at` and accumulate relayed request/message counts
/// ([`heartbeat_app_session`]), the row's `session_ended_at` closes when the
/// proxied response finishes, and [`close_stale_app_sessions`] reaps rows
/// whose serving proxy died mid-connection. Opening a session also sweeps
/// stale rows best-effort, so no dedicated janitor is required to keep the
/// open-session set honest.
pub(crate) async fn start_app_session(
    db: &PgPool,
    session_id: Uuid,
    user_id: Option<Uuid>,
    workspace_id: Uuid,
    agent_id: Uuid,
    access_method: &str,
    slug_or_port: &str,
) -> Result<(), ApiError> {
    // Sweeping here (not on a timer) is deliberate: the proxy surface is the
    // only consumer of the open-session set, and every new dial pays at most
    // one indexed UPDATE. Failures never block the session itself.
    if let Err(error) = close_stale_app_sessions(db).await {
        tracing::warn!(?error, "app session sweep could not run before insert");
    }
    let sql = "INSERT INTO workspace_app_stats \
               (user_id, workspace_id, agent_id, access_method, slug_or_port, session_id, \
                session_started_at, last_heartbeat_at, requests) \
               VALUES ($1, $2, $3, $4, $5, $6, now(), now(), 1)";
    sqlx::query(sql)
        .bind(user_id)
        .bind(workspace_id)
        .bind(agent_id)
        .bind(access_method)
        .bind(slug_or_port)
        .bind(session_id)
        .execute(db)
        .await
        .map_err(|error| db_err("apps:start_app_session", error))?;
    Ok(())
}

/// Refresh one open session: add relayed request/message counts and move the
/// heartbeat forward. Only the row's own session id matches, so one proxy
/// can never bump another tenant's row, and closed sessions are frozen
/// history (0 rows affected). Best-effort by contract, like the start/end
/// writes.
pub(crate) async fn heartbeat_app_session(
    db: &PgPool,
    session_id: Uuid,
    requests_delta: i32,
) -> Result<(), ApiError> {
    let sql = "UPDATE workspace_app_stats \
               SET last_heartbeat_at = now(), requests = COALESCE(requests, 0) + $2 \
               WHERE session_id = $1 AND session_ended_at IS NULL";
    sqlx::query(sql)
        .bind(session_id)
        .bind(requests_delta)
        .execute(db)
        .await
        .map_err(|error| db_err("apps:heartbeat_app_session", error))?;
    Ok(())
}

/// Close one proxied session row. Best-effort by contract: callers log the
/// failure and keep serving (the session was already visible from the
/// start row).
pub(crate) async fn end_app_session(db: &PgPool, session_id: Uuid) -> Result<(), ApiError> {
    let sql = "UPDATE workspace_app_stats SET session_ended_at = now() \
               WHERE session_id = $1 AND session_ended_at IS NULL";
    sqlx::query(sql)
        .bind(session_id)
        .execute(db)
        .await
        .map_err(|error| db_err("apps:end_app_session", error))?;
    Ok(())
}

/// Close sessions whose serving proxy stopped heartbeating within the stale
/// window — a crashed proxy never reaches [`end_app_session`], and without
/// this sweep those rows stay open forever. Returns the number of reaped
/// rows. Tenant-blind by design (staleness is liveness, not authorization)
/// but strictly heartbeat-scoped: live sessions never match the predicate.
pub(crate) async fn close_stale_app_sessions(db: &PgPool) -> Result<u64, ApiError> {
    let sql = "UPDATE workspace_app_stats SET session_ended_at = now() \
               WHERE session_ended_at IS NULL \
                 AND last_heartbeat_at < now() - make_interval(secs => $1)";
    let result = sqlx::query(sql)
        .bind(i64::from(APP_SESSION_STALE_AFTER_SECONDS))
        .execute(db)
        .await
        .map_err(|error| db_err("apps:close_stale_app_sessions", error))?;
    let reaped = usize::try_from(result.rows_affected()).unwrap_or(usize::MAX);
    if reaped > 0 {
        tracing::info!(reaped, "stale app sessions closed by the liveness sweep");
    }
    Ok(result.rows_affected())
}

#[cfg(test)]
mod app_status_safety_tests {
    use super::{
        APP_STATUS_MESSAGE_MAX_BYTES, sanitize_app_status_message, sanitize_app_status_projection,
        sanitize_app_status_transition, sanitize_app_status_uri,
    };

    #[test]
    fn message_normalization_preserves_multibyte_utf8() {
        assert_eq!(sanitize_app_status_message("héllo 🙂"), "héllo 🙂");

        // 160 is not a multiple of the three-byte euro sign. Clipping must
        // stop at the preceding codepoint boundary, not split UTF-8.
        let clipped = sanitize_app_status_message(&"€".repeat(100));
        assert_eq!(clipped, "€".repeat(53));
        assert_eq!(clipped.len(), 159);

        // The two-byte character starts at byte 159, so the 160-byte cap
        // leaves the ASCII prefix intact rather than emitting half a character.
        let boundary = sanitize_app_status_message(&format!("{}é", "a".repeat(159)));
        assert_eq!(boundary, "a".repeat(159));
    }

    #[test]
    fn markup_is_removed_without_retaining_tags() {
        assert_eq!(
            sanitize_app_status_message("<strong>Building</strong> <em>now</em>"),
            "Building now"
        );
        assert_eq!(
            sanitize_app_status_message("<!-- hidden > text --><b>ready</b>"),
            "ready"
        );
        assert_eq!(
            sanitize_app_status_message("<a title=\"1 > 0\">details</a>"),
            "details"
        );
    }

    #[test]
    fn ansi_and_non_printable_characters_do_not_survive() {
        let cleaned =
            sanitize_app_status_message("\x1b[31mred\x1b[0m \x1b]0;title\x07done\0\u{200b}");
        assert_eq!(cleaned, "red done");
        assert!(!cleaned.contains("[31m"));
        assert!(!cleaned.chars().any(char::is_control));

        // Also cover the 8-bit CSI introducer and bidi formatting controls.
        assert_eq!(
            sanitize_app_status_message("\u{009b}32mgreen\u{009c}\u{202e}"),
            "green"
        );
    }

    #[test]
    fn whitespace_is_trimmed_and_collapsed_to_single_spaces() {
        assert_eq!(
            sanitize_app_status_message(" \t first\n\n second\u{2003}third \r"),
            "first second third"
        );
        assert_eq!(sanitize_app_status_message(" \n\t "), "");
    }

    #[test]
    fn malformed_and_disallowed_uris_are_refused() {
        for uri in [
            "not a uri",
            "://bad",
            "https://",
            "http://exa mple.com",
            "https://example.com/\n",
            "javascript:alert(1)",
            "data:text/html,hello",
            "ftp://example.com/file",
        ] {
            assert_eq!(sanitize_app_status_uri(uri), None, "accepted {uri:?}");
        }
    }

    #[test]
    fn mixed_case_allowed_schemes_are_retained() {
        for uri in [
            "HTTP://example.com/path",
            "HtTpS://example.com",
            "FILE:///tmp/status.txt",
        ] {
            assert_eq!(
                sanitize_app_status_uri(uri),
                Some(uri.to_owned()),
                "refused {uri:?}"
            );
        }
    }

    #[test]
    fn oversized_messages_are_clipped_to_the_byte_bound() {
        let clipped = sanitize_app_status_message(&"x".repeat(APP_STATUS_MESSAGE_MAX_BYTES + 1));
        assert_eq!(clipped.len(), APP_STATUS_MESSAGE_MAX_BYTES);
        assert_eq!(clipped, "x".repeat(APP_STATUS_MESSAGE_MAX_BYTES));

        let wide = sanitize_app_status_message(&"é".repeat(200));
        assert!(wide.len() <= APP_STATUS_MESSAGE_MAX_BYTES);
        assert_eq!(wide, "é".repeat(80));
    }

    #[test]
    fn uri_refusal_preserves_the_status_transition_and_clears_only_uri() {
        let (state, message, uri) =
            sanitize_app_status_transition("failure", "build failed", Some("javascript:alert(1)"));
        assert_eq!(state, "failure");
        assert_eq!(message, "build failed");
        assert_eq!(uri, None);
    }

    #[test]
    fn projections_resanitize_legacy_status_values() {
        let (message, uri) =
            sanitize_app_status_projection("<b>legacy</b>\nmessage", "javascript:alert(1)");
        assert_eq!(message, "legacy message");
        assert_eq!(uri, "");

        let (message, uri) = sanitize_app_status_projection("safe", "HTTPS://example.com/status");
        assert_eq!(message, "safe");
        assert_eq!(uri, "HTTPS://example.com/status");
    }
}

#[cfg(test)]
mod subdomain_label_tests {
    use super::{APP_COLS, subdomain_label};
    use crate::apps::subdomain::{AppTarget, parse_app_host};

    #[test]
    fn app_projection_has_unique_complete_columns() {
        let columns: Vec<&str> = APP_COLS.split(',').map(str::trim).collect();
        let mut seen = std::collections::BTreeSet::new();
        for column in &columns {
            assert!(seen.insert(*column), "duplicate projection column {column}");
        }
        for required in [
            "a.id",
            "a.agent_id",
            "a.slug",
            "a.display_name",
            "a.icon",
            "a.command",
            "a.url",
            "a.external",
            "a.subdomain",
            "a.sharing_level",
            "a.healthcheck_url",
            "EXTRACT(EPOCH FROM a.healthcheck_interval)::float8 AS healthcheck_interval_secs",
            "a.healthcheck_threshold",
            "a.tooltip",
            "a.hidden",
            "a.open_in",
            "a.health",
            "a.display_group",
            "w.id AS workspace_id",
            "w.owner_id",
            "w.organization_id",
            "t.max_port_sharing_level::text AS max_port_share_level",
            "w.name AS workspace_name",
            "u.username AS owner_name",
            "ag.name AS agent_name",
            "(ag.first_connected_at IS NOT NULL AND ag.disconnected_at IS NULL) AS agent_live",
        ] {
            assert!(
                seen.contains(required),
                "missing projection column {required}"
            );
        }
    }

    fn parse(label: &str) -> AppTarget {
        parse_app_host(&format!("{label}.apps.example.com"))
            .unwrap_or_else(|| panic!("{label} must parse as an app host"))
            .target
    }

    #[test]
    fn slug_labels_roundtrip_through_the_host_grammar() {
        let label = subdomain_label("code", "main", "dev", "alice").expect("fits");
        assert_eq!(label, "code--dev--alice");
        assert_eq!(
            parse(&label),
            AppTarget::SubdomainApp {
                slug: "code".into()
            }
        );
    }

    #[test]
    fn numeric_port_labels_take_the_port_shape() {
        // Numeric slugs are the grammar's port shape: the agent label is
        // part of the host and the proxy resolves through port shares.
        let label = subdomain_label("8080", "main", "dev", "alice").expect("fits");
        assert_eq!(label, "8080--main--dev--alice");
        assert_eq!(
            parse(&label),
            AppTarget::Port {
                port: 8080,
                agent_name: "main".into()
            }
        );
        // The `s` suffix (HTTPS upstream) rides on the label, not the port.
        let https = subdomain_label("8443s", "main", "dev", "alice").expect("fits");
        assert_eq!(
            parse(&https),
            AppTarget::Port {
                port: 8443,
                agent_name: "main".into()
            }
        );
    }

    #[test]
    fn labels_beyond_the_dns_limit_are_not_emitted() {
        // `code--{w}--alice` costs 13 bytes of label plus the workspace.
        let fits = "w".repeat(50);
        assert!(subdomain_label("code", "main", &fits, "alice").is_some());
        let overflows = "w".repeat(51);
        assert!(subdomain_label("code", "main", &overflows, "alice").is_none());
    }
}

#[cfg(test)]
mod session_stats_pg_tests {
    //! Heartbeat honesty, request accounting, stale-proxy cleanup, and the
    //! tenant boundaries of the app-session lifecycle (spec 09 "App usage";
    //! reference: the upstream proxy collector refreshes session rows while
    //! the app is in use, so a crashed proxy leaves a stale heartbeat rather
    //! than a forever-open row).

    use super::{
        APP_SESSION_STALE_AFTER_SECONDS, close_stale_app_sessions, end_app_session,
        heartbeat_app_session, start_app_session,
    };
    use sqlx::postgres::PgPoolOptions;
    use sqlx::{PgPool, Row};
    use uuid::Uuid;

    /// Starts Postgres and migrates a fresh database. The returned `TestPg`
    /// must stay bound by the caller: dropping it stops the private
    /// container backing the pool.
    async fn migrated_pool(tag: &str) -> Option<(libredev_db::TestPg, PgPool)> {
        let Some(pg) = libredev_db::TestPg::start_or_skip()
            .await
            .expect("classify pg")
        else {
            eprintln!("SKIP {tag}: Postgres is unavailable");
            return None;
        };
        let fresh = pg.fresh_db(tag).await.expect("fresh db");
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&fresh.url)
            .await
            .expect("pool");
        let migrations = libredev_db::bundled_migrations().expect("migrations");
        libredev_db::migrate(&pool, &migrations, libredev_db::MigrateDirection::Up)
            .await
            .expect("telemetry migrations apply");
        Some((pg, pool))
    }

    async fn open_row(pool: &PgPool, session: Uuid) -> sqlx::postgres::PgRow {
        sqlx::query(
            "SELECT requests, session_ended_at, last_heartbeat_at FROM workspace_app_stats \
             WHERE session_id = $1",
        )
        .bind(session)
        .fetch_one(pool)
        .await
        .expect("session row")
    }

    async fn backdate(pool: &PgPool, session: Uuid, seconds: i64) {
        sqlx::query(
            "UPDATE workspace_app_stats \
                SET last_heartbeat_at = now() - make_interval(secs => $2) \
              WHERE session_id = $1",
        )
        .bind(session)
        .bind(seconds)
        .execute(pool)
        .await
        .expect("backdate");
    }

    #[tokio::test]
    async fn telemetry_columns_exist_after_migrations() {
        let Some((_pg, pool)) = migrated_pool("app-telemetry-columns").await else {
            return;
        };
        let columns: Vec<String> = sqlx::query_scalar(
            "SELECT table_name || '.' || column_name FROM information_schema.columns \
              WHERE table_schema = 'public' \
                AND ((table_name = 'workspace_app_stats' AND column_name = 'last_heartbeat_at') \
                  OR (table_name = 'agent_stats' \
                      AND column_name IN \
                          ('rx_packets', 'tx_packets', 'latency_ms', 'apps_session_count')))",
        )
        .fetch_all(&pool)
        .await
        .expect("column inventory");
        for want in [
            "workspace_app_stats.last_heartbeat_at",
            "agent_stats.rx_packets",
            "agent_stats.tx_packets",
            "agent_stats.latency_ms",
            "agent_stats.apps_session_count",
        ] {
            assert!(columns.iter().any(|c| c == want), "{want} missing");
        }
    }

    #[tokio::test]
    async fn heartbeat_refreshes_requests_and_liveness_and_freezes_after_end() {
        let Some((_pg, pool)) = migrated_pool("app-telemetry-heartbeat").await else {
            return;
        };
        let session = Uuid::now_v7();
        start_app_session(
            &pool,
            session,
            Some(Uuid::now_v7()),
            Uuid::now_v7(),
            Uuid::now_v7(),
            "subdomain",
            "code",
        )
        .await
        .expect("start");
        let row = open_row(&pool, session).await;
        let requests: i32 = row.get("requests");
        let started: chrono::DateTime<chrono::Utc> = row.get("last_heartbeat_at");
        assert!(
            row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("session_ended_at")
                .is_none()
        );
        assert_eq!(requests, 1, "the opening request is counted");

        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        heartbeat_app_session(&pool, session, 4)
            .await
            .expect("heartbeat");
        let row = open_row(&pool, session).await;
        assert_eq!(
            row.get::<i32, _>("requests"),
            requests + 4,
            "relayed requests accumulate"
        );
        assert!(
            row.get::<chrono::DateTime<chrono::Utc>, _>("last_heartbeat_at") > started,
            "the heartbeat moved forward"
        );

        // A zero-delta beat still refreshes liveness without touching counts.
        backdate(&pool, session, 120).await;
        heartbeat_app_session(&pool, session, 0)
            .await
            .expect("beat");
        let row = open_row(&pool, session).await;
        assert_eq!(row.get::<i32, _>("requests"), requests + 4);
        let aged = row.get::<chrono::DateTime<chrono::Utc>, _>("last_heartbeat_at");
        assert!(
            (chrono::Utc::now() - aged).num_seconds() < 60,
            "beat refreshed the heartbeat"
        );

        // Closed sessions are frozen history: later beats are no-ops.
        end_app_session(&pool, session).await.expect("end");
        heartbeat_app_session(&pool, session, 99)
            .await
            .expect("post-end beat");
        let row = open_row(&pool, session).await;
        assert_eq!(
            row.get::<i32, _>("requests"),
            requests + 4,
            "closed rows never reopen"
        );
    }

    #[tokio::test]
    async fn sweep_closes_stale_rows_only_never_live_or_foreign_sessions() {
        let Some((_pg, pool)) = migrated_pool("app-telemetry-sweep").await else {
            return;
        };
        let (user_a, user_b) = (Uuid::now_v7(), Uuid::now_v7());
        let (ws_a, ws_b) = (Uuid::now_v7(), Uuid::now_v7());
        let (agent_a, agent_b) = (Uuid::now_v7(), Uuid::now_v7());
        let stale = Uuid::now_v7();
        let live_same_tenant = Uuid::now_v7();
        let live_other_tenant = Uuid::now_v7();
        for (session, user, workspace, agent) in [
            (stale, user_a, ws_a, agent_a),
            (live_same_tenant, user_a, ws_a, agent_a),
            (live_other_tenant, user_b, ws_b, agent_b),
        ] {
            start_app_session(
                &pool,
                session,
                Some(user),
                workspace,
                agent,
                "subdomain",
                "code",
            )
            .await
            .expect("start");
        }
        backdate(
            &pool,
            stale,
            i64::from(APP_SESSION_STALE_AFTER_SECONDS) + 60,
        )
        .await;

        let reaped = close_stale_app_sessions(&pool).await.expect("sweep");
        assert_eq!(reaped, 1, "exactly the dead proxy's row is reaped");
        assert!(
            open_row(&pool, stale)
                .await
                .get::<Option<chrono::DateTime<chrono::Utc>>, _>("session_ended_at")
                .is_some(),
            "the stale row closed"
        );
        for survivor in [live_same_tenant, live_other_tenant] {
            let row = open_row(&pool, survivor).await;
            assert!(
                row.get::<Option<chrono::DateTime<chrono::Utc>>, _>("session_ended_at")
                    .is_none(),
                "a heartbeating session survives the sweep"
            );
            assert_eq!(
                row.get::<i32, _>("requests"),
                1,
                "survivors keep their facts"
            );
        }

        // Tenant isolation: a beat can only ever touch the row keyed by its
        // own session id; other tenants' rows are structurally unreachable.
        let forged = Uuid::now_v7();
        heartbeat_app_session(&pool, forged, 500)
            .await
            .expect("forged beat");
        let other = open_row(&pool, live_other_tenant).await;
        assert_eq!(
            other.get::<i32, _>("requests"),
            1,
            "no cross-session writes"
        );
    }

    #[tokio::test]
    async fn session_start_sweeps_stale_rows_without_a_janitor() {
        let Some((_pg, pool)) = migrated_pool("app-telemetry-start-sweep").await else {
            return;
        };
        let abandoned = Uuid::now_v7();
        start_app_session(
            &pool,
            abandoned,
            Some(Uuid::now_v7()),
            Uuid::now_v7(),
            Uuid::now_v7(),
            "subdomain",
            "vnc",
        )
        .await
        .expect("start");
        backdate(
            &pool,
            abandoned,
            i64::from(APP_SESSION_STALE_AFTER_SECONDS) + 5,
        )
        .await;

        let newcomer = Uuid::now_v7();
        start_app_session(
            &pool,
            newcomer,
            Some(Uuid::now_v7()),
            Uuid::now_v7(),
            Uuid::now_v7(),
            "subdomain",
            "vnc",
        )
        .await
        .expect("start");

        assert!(
            open_row(&pool, abandoned)
                .await
                .get::<Option<chrono::DateTime<chrono::Utc>>, _>("session_ended_at")
                .is_some(),
            "the crashed proxy's row was swept by the next dial"
        );
        assert!(
            open_row(&pool, newcomer)
                .await
                .get::<Option<chrono::DateTime<chrono::Utc>>, _>("session_ended_at")
                .is_none(),
        );
    }
}
