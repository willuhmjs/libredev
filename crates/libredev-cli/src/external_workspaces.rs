//! `external-workspaces` — the command family for workspaces whose agents
//! run on physical machines or VMs. This module is **intentionally
//! unregistered**: the active registration gate owns the `cli.rs` command
//! tree and the `lib.rs` dispatch table, so the family ships self-contained
//! here and the post-gate CLI integration lane adds exactly three glue
//! pieces (a `mod` declaration, one `Command` variant, one dispatch arm).
//! The exact glue is documented in `reports/external-workspaces-cli.md`.
//!
//! Three verbs ride the server surface that already exists
//! (`libredev-server::workspaces::external_agent`):
//!
//! * `create` — the same `POST /workspaces` an ordinary create submits
//!   (organization-safe template resolution from `resolution.rs` and the
//!   build wait are reused unchanged), then inspects the *latest build's*
//!   external-agent resources and prints the install instructions a headless
//!   user cannot reach without a browser. The install token lives only in the
//!   build's provisioner state once the build has applied, so `--no-wait`
//!   prints an honest pointer instead of instructions.
//! * `agent-instructions` — resolves `[owner/]workspace[.agent]` through the
//!   same bounded resolver, selects the external agent from the latest build
//!   (only root agents are install targets; root/child name collisions are an
//!   ambiguity, never a guess), and calls the existing typed credential
//!   method `libredev_client::Client::external_agent_credentials` through a
//!   test seam so both wire answers decode through the same path tests drive.
//! * `list` — `GET /workspaces?has_external_agent=true` filters on the
//!   latest build's projected flag before keyset pagination. The CLI retains
//!   a fixed page size, a hard page ceiling, and a client-side check on
//!   `latest_build.has_external_agent` or an external resource kind for
//!   compatibility with older servers that ignore the new query key. When
//!   the ceiling stops the scan early the listing says so — on stderr and as
//!   `truncated`/`next_cursor` fields in JSON — instead of pretending
//!   completeness or continuing to page. Every continuation repeats the
//!   server filter, so a cursor never silently reverts to an unfiltered scan.
//!
//! Secret handling: install commands embed agent tokens. Credential material
//! reaches output only through the explicitly requested
//! `agent-instructions`/`create` instruction rendering; the text form carries
//! a stderr note that it is secret-bearing, JSON keeps the server's exact key
//! discipline (a token answer has no `identity_provider` key, an identity
//! answer no `agent_token` key), and credentials-route failures are rephrased
//! to name only the workspace, the agent, and the status — never a response
//! body. The 404 keeps its existence-hiding shape: a missing agent, a build
//! without external agents, and a caller who may not connect all render the
//! same message, so the CLI never guesses what the deployment refused to
//! distinguish.

use std::io::Write;

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use clap::{Args, FromArgMatches, Subcommand};
use serde_json::{Value, json};

use crate::cli::{OutputFormat, TableArgs};
use crate::client::{self, ControlPlane};
use crate::list_rows;
use crate::Context;
use crate::EXIT_OK;
use libredev_client::types::jobs::ExternalAgentCredentials;

/// Resource kinds that mark an external agent on the wire. Mirrors the
/// server's `EXTERNAL_AGENT_RESOURCE_TYPES` (`libredev_external_agent` plus
/// the `coder_external_agent` bridge spelling) as a wire contract, not an
/// import — the CLI must keep working against servers that spell either one.
const EXTERNAL_AGENT_RESOURCE_KINDS: [&str; 2] = ["libredev_external_agent", "coder_external_agent"];

/// Keyset page size for `external-workspaces list` (the server accepts
/// `limit` in `1..=255`).
const LIST_PAGE_SIZE: &str = "200";
/// Hard ceiling on pages one `list` invocation scans. The honest contract is
/// "first N filtered pages, truncated flag when more may exist", never an
/// unbounded crawl of every visible workspace. The ceiling remains necessary
/// for older servers that ignore `has_external_agent` and for result sets
/// larger than one filtered page.
const MAX_LIST_PAGES: usize = 5;

/// `libredev external-workspaces <action>`. Registered by the post-gate CLI
/// integration lane; see `reports/external-workspaces-cli.md` for the exact
/// `cli.rs` variant and `lib.rs` dispatch arm to add.
#[derive(Debug, Args)]
pub struct ExternalWorkspacesArgs {
    /// External-workspace action
    #[command(subcommand)]
    pub action: ExternalWorkspacesCommand,
}

/// External-workspace verbs.
#[derive(Debug, Subcommand)]
#[command(rename_all = "kebab-case")]
pub enum ExternalWorkspacesCommand {
    /// Create an external workspace from a template that defines a
    /// `libredev_external_agent` resource, then print its install commands
    /// (the printed commands carry install credentials)
    Create {
        /// Workspace name
        name: String,
        /// Template (name inside the configured organization, or id); must
        /// produce an external agent
        #[arg(long, value_name = "TEMPLATE")]
        template: String,
        /// Template parameter as KEY=VALUE (repeatable)
        #[arg(long, value_name = "KEY=VALUE")]
        var: Vec<String>,
        /// Return as soon as the create build is enqueued; install
        /// instructions only exist after the build succeeds, so this prints
        /// a pointer to `agent-instructions` instead of a secret-less failure
        #[arg(long)]
        no_wait: bool,
        #[command(flatten)]
        table: TableArgs,
    },
    /// Print the install command for one external agent. The output is
    /// secret-bearing for token-authenticated agents; it is never written to
    /// logs or embedded in errors
    #[command(visible_alias = "instructions")]
    AgentInstructions {
        /// Workspace reference `[owner/]workspace`, optionally suffixed
        /// `.agent` to select one agent when the build carries several
        #[arg(value_name = "[owner/]workspace[.agent]")]
        workspace: String,
        #[command(flatten)]
        table: TableArgs,
    },
    /// List external workspaces (bounded filtered keyset scan with honest
    /// truncation)
    #[command(visible_alias = "ls")]
    List {
        /// Restrict the scan to one owner (username or `me`)
        #[arg(long, value_name = "USERNAME")]
        owner: Option<String>,
        /// Continue a truncated scan from the cursor a previous run reported
        #[arg(long, value_name = "CURSOR")]
        after: Option<String>,
        #[command(flatten)]
        table: TableArgs,
    },
}

/// Build the standalone `external-workspaces` command tree.
///
/// The root integration reuses the same [`ExternalWorkspacesArgs`] inside its
/// `Command::ExternalWorkspaces` variant. Keeping this builder here (the same
/// seam `prebuilds.rs` provides) lets grammar and alias tests run before that
/// registration exists.
#[must_use]
pub fn command() -> clap::Command {
    <ExternalWorkspacesArgs as Args>::augment_args(
        clap::Command::new("external-workspaces")
            .about("Workspaces whose agents run on external machines")
            .subcommand_required(true)
            .arg_required_else_help(true),
    )
}

/// Parse a standalone `external-workspaces` invocation into its action.
///
/// # Errors
///
/// Returns clap's usage error for a missing or unknown verb, or another
/// invalid argument shape.
pub fn parse_from<I, T>(argv: I) -> std::result::Result<ExternalWorkspacesCommand, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let matches = command().try_get_matches_from(argv)?;
    Ok(<ExternalWorkspacesArgs as FromArgMatches>::from_arg_matches(&matches)?.action)
}

/// Run the `external-workspaces` command family.
pub(crate) async fn run(
    action: ExternalWorkspacesCommand,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    match action {
        ExternalWorkspacesCommand::Create {
            name,
            template,
            var,
            no_wait,
            table,
        } => {
            let credentials = TypedCredentials::new(ctx)?;
            create(
                &name,
                &template,
                &var,
                no_wait,
                &table,
                cp,
                ctx,
                &credentials,
                out,
                err,
            )
            .await
        }
        ExternalWorkspacesCommand::AgentInstructions { workspace, table } => {
            let credentials = TypedCredentials::new(ctx)?;
            agent_instructions(&workspace, &table, cp, ctx, &credentials, out, err).await
        }
        ExternalWorkspacesCommand::List { owner, after, table } => {
            list(
                owner.as_deref(),
                after.as_deref(),
                &table,
                cp,
                ctx,
                out,
                err,
            )
            .await
        }
    }
}

/// Everything the family needs from the credentials route, as a seam so
/// tests drive the exact token/identity wire answers without a network.
/// Production ([`TypedCredentials`]) calls the one existing typed method
/// `libredev_client::Client::external_agent_credentials`; this lane must not
/// change that client.
#[async_trait]
pub(crate) trait CredentialsApi: Send + Sync {
    /// Fetch install credentials for one named external agent of the
    /// workspace's latest build. Errors are secret-free by construction: the
    /// variants name only the workspace, the agent, and a status/detail.
    ///
    /// # Errors
    ///
    /// [`CredentialsFailure`] mirrors the route's fixed refusals; a `404`
    /// keeps its existence-hiding meaning.
    async fn credentials(
        &self,
        workspace_id: &str,
        agent_name: &str,
    ) -> std::result::Result<ExternalAgentCredentials, CredentialsFailure>;
}

/// Refusals from the credentials route, phrased so no response body (and
/// therefore no secret, and no extra existence signal) can ride along.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CredentialsFailure {
    /// The deployment answered its fixed existence-hiding `404`: a missing
    /// agent, a latest build without external agents, and a caller who may
    /// not connect are deliberately indistinguishable, and the CLI never
    /// guesses which one happened.
    #[error(
        "no install credentials for external agent {agent:?} on workspace {workspace:?}: the \
         name may not match an agent of the latest build, the latest build may carry no external \
         agent, or this caller may not connect to the workspace; the deployment answers all of \
         these with the same 404 so existence stays hidden"
    )]
    Hidden {
        /// Workspace the credentials were requested for.
        workspace: String,
        /// Agent name the request carried.
        agent: String,
    },
    /// A non-404 HTTP status. Only the status is surfaced — the server's
    /// error envelope never reaches the message.
    #[error(
        "external agent credentials request for agent {agent:?} on workspace {workspace:?} \
         failed: HTTP {status}"
    )]
    Denied {
        /// Workspace the credentials were requested for.
        workspace: String,
        /// Agent name the request carried.
        agent: String,
        /// HTTP status code.
        status: u16,
    },
    /// Transport-level failure; `detail` comes from transport errors only,
    /// which never carry a response body.
    #[error(
        "external agent credentials request for agent {agent:?} on workspace {workspace:?} \
         failed: {detail}"
    )]
    Unavailable {
        /// Workspace the credentials were requested for.
        workspace: String,
        /// Agent name the request carried.
        agent: String,
        /// Transport-level description, body-free.
        detail: String,
    },
}

/// Production seam over the existing typed client.
struct TypedCredentials {
    client: libredev_client::Client,
}

impl TypedCredentials {
    fn new(ctx: &Context) -> Result<Self> {
        // Gate 118 rewiring (gate-117 table): the credentials fetch rides
        // the ONE resolved `--client-tls-ca-file` policy via the CLI seam,
        // never a default-roots `Client::new`.
        Ok(Self {
            client: crate::client::typed_client(ctx)?,
        })
    }
}

#[async_trait]
impl CredentialsApi for TypedCredentials {
    async fn credentials(
        &self,
        workspace_id: &str,
        agent_name: &str,
    ) -> std::result::Result<ExternalAgentCredentials, CredentialsFailure> {
        let workspace_uuid = uuid::Uuid::parse_str(workspace_id).map_err(|_| {
            CredentialsFailure::Unavailable {
                workspace: workspace_id.to_owned(),
                agent: agent_name.to_owned(),
                detail: "workspace resolution returned a reference that is not a workspace id"
                    .to_owned(),
            }
        })?;
        self.client
            .external_agent_credentials(workspace_uuid, agent_name)
            .await
            .map_err(|error| map_credentials_error(workspace_id, agent_name, error))
    }
}

/// Map a typed-client failure onto the secret-free refusal vocabulary. The
/// `404` (with or without a decodable envelope) keeps the existence-hiding
/// message; every other status surfaces as the status alone; the raw body of
/// an undecodable error is deliberately dropped rather than reflected.
fn map_credentials_error(
    workspace: &str,
    agent: &str,
    error: libredev_client::Error,
) -> CredentialsFailure {
    let (workspace, agent) = (workspace.to_owned(), agent.to_owned());
    match error {
        libredev_client::Error::Api { status: 404, .. }
        | libredev_client::Error::Status { status: 404, .. } => CredentialsFailure::Hidden {
            workspace,
            agent,
        },
        libredev_client::Error::Api { status, .. }
        | libredev_client::Error::Status { status, .. } => {
            CredentialsFailure::Denied {
                workspace,
                agent,
                status,
            }
        }
        other => CredentialsFailure::Unavailable {
            detail: other.to_string(),
            workspace,
            agent,
        },
    }
}

/// One rendered install instruction. Deliberately without `Debug`: the
/// embedded credentials struct redacts its own fields, but a derived `Debug`
/// here could still print names into an error chain, and this type only ever
/// exists to be rendered to the one requested output.
struct Instruction {
    workspace: String,
    agent: String,
    credentials: ExternalAgentCredentials,
}

impl Instruction {
    /// Re-serialize the exact server answer (token answers carry no
    /// `identity_provider` key, identity answers no `agent_token` key) and
    /// label it with workspace, agent, and auth type.
    fn to_json(&self) -> Result<Value> {
        let auth_type = auth_type_name(&self.credentials)?;
        let mut value = serde_json::to_value(&self.credentials)
            .map_err(|error| anyhow!("cannot render external agent credentials: {error}"))?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| anyhow!("external agent credentials decoded into a non-object value"))?;
        object.insert("workspace".to_owned(), json!(self.workspace));
        object.insert("agent".to_owned(), json!(self.agent));
        object.insert("auth_type".to_owned(), json!(auth_type));
        Ok(value)
    }
}

/// Classify a credential answer by the key that is present, never by
/// guessing: the mounted contract promises exactly one of the two shapes.
fn auth_type_name(credentials: &ExternalAgentCredentials) -> Result<&'static str> {
    match (
        credentials.agent_token.as_deref(),
        credentials.identity_provider.as_deref(),
    ) {
        (Some(_), None) => Ok("token"),
        (None, Some(_)) => Ok("instance_identity"),
        _ => Err(anyhow!(
            "the deployment returned an external-agent credential answer that is neither a \
             token nor an instance-identity answer; refusing to render it"
        )),
    }
}

/// `external-workspaces create`: submit the ordinary create, follow the
/// build, then read the latest build's external agents off the canonical
/// workspace view and print one install instruction per root agent.
#[expect(
    clippy::too_many_arguments,
    reason = "one command's flags stay grouped at the handler boundary"
)]
async fn create(
    name: &str,
    template: &str,
    var: &[String],
    no_wait: bool,
    table: &TableArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    credentials: &dyn CredentialsApi,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    // Gate-75's organization-safe resolver: a name resolves only inside the
    // configured/default organization, an explicit id stays a direct-id
    // operation, and neither ever falls back into another organization.
    let template_id = crate::resolution::resolve_template_id(cp, ctx, template).await?;
    let path = "/api/v1/workspaces";
    let response = client::remote(
        cp,
        ctx,
        "POST",
        path,
        Some(json!({
            "name": name,
            "template_id": template_id,
            "parameters": crate::parse_parameters(var)?,
        })),
    )
    .await?;
    // Machine contract: in JSON mode stdout carries exactly one document —
    // the array of instruction objects — so the human mutation echo and the
    // build-log stream (which rides the same writer) stay out of the pipe.
    // Table mode mirrors the ordinary create echo, then the build logs, then
    // the instruction block.
    let json_output = table.output == OutputFormat::Json;
    if !json_output {
        crate::render_mutation_response(&response, "POST", path, out)?;
    }
    let workspace_id = response
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| anyhow!("workspace create response carries no id; refusing to guess"))?;
    if no_wait {
        // The install token exists only in the applied build's provisioner
        // state; inventing an instruction before then would be a lie, and a
        // credentials call would honestly 404. Point at the follow-up instead.
        let _ = writeln!(
            err,
            "note: the create build is still running; install instructions exist once it \
             succeeds — rerun `libredev external-workspaces agent-instructions {name}` to \
             fetch them"
        )?;
        return Ok(EXIT_OK);
    }
    let build_id = response
        .get("latest_build")
        .and_then(|build| build.get("id"))
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("workspace create response carries no latest build id; refusing to guess"))?;
    let (status, error) = if json_output {
        let mut sink = std::io::sink();
        crate::wait_for_build_with_logs(cp, ctx, build_id, &mut sink).await?
    } else {
        crate::wait_for_build_with_logs(cp, ctx, build_id, out).await?
    };
    crate::ensure_build_succeeded("external workspace create build", status, error)?;
    let instructions = install_instructions(cp, ctx, credentials, workspace_id).await?;
    if json_output {
        let values: Vec<Value> = instructions
            .iter()
            .map(Instruction::to_json)
            .collect::<Result<_>>()?;
        crate::write_response(&Value::Array(values), OutputFormat::Json, &[], out)?;
    } else {
        render_instructions_text(&instructions, out, err)?;
    }
    Ok(EXIT_OK)
}

/// Fetch install instructions for every root external agent of the
/// workspace's current latest build (canonical read projection).
async fn install_instructions(
    cp: &dyn ControlPlane,
    ctx: &Context,
    credentials: &dyn CredentialsApi,
    workspace_id: &str,
) -> Result<Vec<Instruction>> {
    let body = client::remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/workspaces/{workspace_id}"),
        None,
    )
    .await?;
    let workspace = body
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .unwrap_or(workspace_id)
        .to_owned();
    let build = body
        .get("latest_build")
        .filter(|build| build.is_object())
        .ok_or_else(|| {
            anyhow!("workspace {workspace:?} has no latest build; external agents receive \
                     install credentials only after their first build")
        })?;
    let names = external_agent_names(build);
    if names.roots.is_empty() {
        bail!(
            "workspace {workspace:?} carries no external agent in its latest build; only \
             templates defining a `libredev_external_agent` resource can produce external \
             workspaces — recreate from an external-agent template if this workspace was \
             meant to be external"
        );
    }
    let mut instructions = Vec::with_capacity(names.roots.len());
    for agent in &names.roots {
        instructions.push(Instruction {
            workspace: workspace.clone(),
            agent: agent.clone(),
            credentials: credentials.credentials(workspace_id, agent).await?,
        });
    }
    Ok(instructions)
}

/// `external-workspaces agent-instructions [owner/]workspace[.agent]`.
async fn agent_instructions(
    reference: &str,
    table: &TableArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    credentials: &dyn CredentialsApi,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    let (workspace_reference, wanted) = split_agent_reference(reference);
    // Gate-75's bounded resolver again: `owner/name` or bare name, one
    // `limit=2` filtered page, and non-404 failures (including the
    // existence-hiding `404` on an id read) surface verbatim — a denied
    // caller learns nothing beyond what the deployment itself discloses.
    let workspace_id =
        crate::resolution::resolve_workspace_id(cp, ctx, &workspace_reference).await?;
    let body = client::remote(
        cp,
        ctx,
        "GET",
        &format!("/api/v1/workspaces/{workspace_id}"),
        None,
    )
    .await?;
    let workspace = body
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .unwrap_or(reference)
        .to_owned();
    let build = body
        .get("latest_build")
        .filter(|build| build.is_object())
        .ok_or_else(|| {
            anyhow!("workspace {workspace:?} has no latest build; external agents receive \
                     install credentials only after their first build")
        })?;
    let names = external_agent_names(build);
    let agent = select_agent_name(&names, wanted.as_deref(), &workspace, reference)?;
    // The credentials route is keyed by the agent's canonical (wire) name;
    // the user's spelling only selects, never travels.
    let fetched = credentials.credentials(&workspace_id, &agent).await?;
    let instruction = Instruction {
        workspace,
        agent,
        credentials: fetched,
    };
    match table.output {
        OutputFormat::Json => {
            crate::write_response(&instruction.to_json()?, OutputFormat::Json, &[], out)?;
        }
        OutputFormat::Table => {
            render_instructions_text(std::slice::from_ref(&instruction), out, err)?;
        }
    }
    Ok(EXIT_OK)
}

/// `external-workspaces list`: bounded keyset scan with the server-side
/// latest-build external-agent predicate on every page and an honest
/// truncation report. The local predicate remains as defense in depth for
/// older servers that ignore the query key; removing it would make those
/// servers leak ordinary workspaces into this command. `--after` continues a
/// previously truncated scan from the cursor it reported, with the same
/// filter, owner, and page bound.
async fn list(
    owner: Option<&str>,
    after: Option<&str>,
    table: &TableArgs,
    cp: &dyn ControlPlane,
    ctx: &Context,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<i32> {
    let mut rows: Vec<Value> = Vec::new();
    let mut cursor = after.map(str::to_owned);
    let mut pages = 0usize;
    let mut truncated = false;
    loop {
        let path = list_page_path(owner, cursor.as_deref());
        let body = client::remote(cp, ctx, "GET", &path, None).await?;
        pages += 1;
        for row in list_rows(&body, "workspaces")?
            .iter()
            .filter(|row| is_external_workspace(row))
        {
            rows.push((*row).clone());
        }
        let next = body
            .get("next_cursor")
            .and_then(Value::as_str)
            .filter(|cursor| !cursor.is_empty())
            .map(str::to_owned);
        let Some(next_cursor) = next else {
            cursor = None;
            break;
        };
        if pages >= MAX_LIST_PAGES {
            truncated = true;
            cursor = Some(next_cursor);
            break;
        }
        cursor = Some(next_cursor);
    }
    // Computed before rendering: both output paths move `rows` into their
    // document, and the honesty checks below must still see the results.
    let empty = rows.is_empty();
    match table.output {
        OutputFormat::Json => crate::write_response(
            &json!({ "items": rows, "truncated": truncated, "next_cursor": cursor.as_deref() }),
            OutputFormat::Json,
            &table.column,
            out,
        )?,
        OutputFormat::Table => {
            crate::write_response(&json!({ "items": rows }), table.output, &table.column, out)?;
        }
    }
    if truncated {
        let _ = writeln!(
            err,
            "warning: stopped after {pages} filtered pages of up to {LIST_PAGE_SIZE} \
             workspaces; more external workspaces may exist — rerun with --after {} to \
             continue the same filtered scan",
            cursor.as_deref().unwrap_or_default()
        )?;
    }
    if empty && !truncated {
        let _ = writeln!(
            err,
            "no external workspaces found. Create one:\n\n  \
             libredev external-workspaces create <name> --template <template>\n"
        )?;
    }
    Ok(EXIT_OK)
}

/// One filtered keyset page path. The server caps `limit` at 255; owner and
/// the latest-build external-agent predicate stay server-side (they narrow
/// visibility, never widen it) so the scan budget covers only the requested
/// scope. Repeating the predicate on every cursor hop is required: a cursor
/// positions the ordering but does not encode the filter selection.
fn list_page_path(owner: Option<&str>, after: Option<&str>) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("limit", LIST_PAGE_SIZE);
    query.append_pair("has_external_agent", "true");
    if let Some(owner) = owner {
        query.append_pair("owner", owner);
    }
    if let Some(after) = after {
        query.append_pair("after", after);
    }
    let query = query.finish();
    format!("/api/v1/workspaces?{query}")
}

/// A workspace row is external when its latest build is flagged
/// `has_external_agent` or carries a resource of an external-agent kind. The
/// flag is the authoritative projection; the resource scan is defense in
/// depth against older projections that predate the flag.
fn is_external_workspace(row: &Value) -> bool {
    let Some(build) = row.get("latest_build") else {
        return false;
    };
    if build
        .get("has_external_agent")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return true;
    }
    build
        .get("resources")
        .and_then(Value::as_array)
        .is_some_and(|resources| resources.iter().any(is_external_resource))
}

fn is_external_resource(resource: &Value) -> bool {
    resource
        .get("kind")
        .and_then(Value::as_str)
        .is_some_and(|kind| EXTERNAL_AGENT_RESOURCE_KINDS.contains(&kind))
}

/// Agent names found on external-agent-kind resources of one latest build.
/// Root agents (no `parent_id`) are the install targets the credentials
/// route serves; child agents (a devcontainer sub-agent reports through its
/// parent) never receive install credentials and are kept only so a name
/// collision can be reported instead of guessed.
#[derive(Default)]
struct ExternalAgentNames {
    roots: Vec<String>,
    children: Vec<String>,
}

impl ExternalAgentNames {
    fn describe(&self) -> String {
        if self.roots.is_empty() && self.children.is_empty() {
            return "none".to_owned();
        }
        let mut parts = Vec::with_capacity(self.roots.len() + self.children.len());
        parts.extend(self.roots.iter().map(|name| format!("{name} (root)")));
        parts.extend(self.children.iter().map(|name| format!("{name} (child)")));
        parts.join(", ")
    }
}

fn external_agent_names(build: &Value) -> ExternalAgentNames {
    let mut names = ExternalAgentNames::default();
    let Some(resources) = build.get("resources").and_then(Value::as_array) else {
        return names;
    };
    for resource in resources.iter().filter(|resource| is_external_resource(resource)) {
        let agents = resource
            .get("agents")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for agent in agents {
            let Some(name) = agent
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty())
            else {
                continue;
            };
            // Explicit JSON `null` (and the legacy empty-string spelling)
            // means root; any non-empty parent id marks a child.
            let parent = agent.get("parent_id").and_then(Value::as_str);
            if parent.is_some_and(|parent| !parent.is_empty()) {
                names.children.push(name.to_owned());
            } else {
                names.roots.push(name.to_owned());
            }
        }
    }
    names
}

/// Pick the agent the credentials route should be called with, mirroring the
/// server's case-insensitive by-name match while refusing to guess whenever
/// the wire carries more than one candidate row.
fn select_agent_name(
    names: &ExternalAgentNames,
    wanted: Option<&str>,
    workspace: &str,
    reference: &str,
) -> Result<String> {
    match wanted {
        Some(wanted) => {
            let roots: Vec<&String> = names
                .roots
                .iter()
                .filter(|name| name.eq_ignore_ascii_case(wanted))
                .collect();
            let children: Vec<&String> = names
                .children
                .iter()
                .filter(|name| name.eq_ignore_ascii_case(wanted))
                .collect();
            match (roots.as_slice(), children.as_slice()) {
                ([root], []) => Ok((*root).clone()),
                ([], [_]) => Err(anyhow!(
                    "workspace {workspace:?} agent {wanted:?} is a child agent; child agents \
                     report through their parent and receive no install command — name the root \
                     external agent instead"
                )),
                ([], []) => Err(anyhow!(
                    "workspace {workspace:?} has no external agent named {wanted:?} (latest \
                     build external agents: {})",
                    names.describe()
                )),
                _ => Err(anyhow!(
                    "agent name {wanted:?} is ambiguous on workspace {workspace:?}: it matches \
                     {} root and {} child external-agent rows (latest build external agents: \
                     {}); the credentials route is keyed by name, so the CLI refuses to guess \
                     which row the deployment would answer",
                    roots.len(),
                    children.len(),
                    names.describe()
                )),
            }
        }
        None => match names.roots.as_slice() {
            [] => Err(anyhow!(
                "workspace {workspace:?} has no root external agent in its latest build \
                 (latest build external agents: {}); only a `libredev_external_agent` resource \
                 produces install commands",
                names.describe()
            )),
            [only] => Ok(only.clone()),
            many => Err(anyhow!(
                "workspace {workspace:?} has {} root external agents ({}); name one with a \
                 `.agent` suffix, for example `{reference}.{}`",
                many.len(),
                names.describe(),
                many[0]
            )),
        },
    }
}

/// Split `[owner/]workspace[.agent]`: workspace names and owner/name
/// references can never contain a dot (the server's name rule is
/// `^[a-z][a-z0-9-]{0,63}$`), so the last dot separates the agent selector.
/// An empty side keeps the whole reference intact so the resolver reports
/// the malformed reference honestly.
fn split_agent_reference(reference: &str) -> (String, Option<String>) {
    match reference.rsplit_once('.') {
        Some((workspace, agent)) if !workspace.is_empty() && !agent.is_empty() => {
            (workspace.to_owned(), Some(agent.to_owned()))
        }
        _ => (reference.to_owned(), None),
    }
}

/// Render the requested instruction block on stdout. Token-bearing answers
/// get a stderr note that the output is secret-bearing; identity answers
/// carry no token and get no false warning. Nothing here ever writes a
/// credential to `err`.
fn render_instructions_text(
    items: &[Instruction],
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<()> {
    match items {
        [] => return Ok(()),
        [item] => {
            writeln!(out)?;
            writeln!(
                out,
                "To attach the external agent to workspace {:?}, run this command on the \
                 target machine:",
                item.workspace
            )?;
            writeln!(out)?;
            writeln!(out, "{}", item.credentials.command)?;
        }
        many => {
            writeln!(out)?;
            writeln!(
                out,
                "To attach the external agents of workspace {:?}, run each command on its \
                 target machine:",
                many[0].workspace
            )?;
            for item in many {
                writeln!(out)?;
                writeln!(out, "For agent {:?}:", item.agent)?;
                writeln!(out, "{}", item.credentials.command)?;
            }
        }
    }
    if items
        .iter()
        .any(|item| item.credentials.agent_token.is_some())
    {
        let _ = writeln!(
            err,
            "note: the printed install command(s) may embed an agent install token; treat \
             them like passwords"
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::ClientError;
    use crate::session::SessionStore;

    const ORG: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f301";
    const TEMPLATE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f302";
    const WORKSPACE_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f303";
    const BUILD_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f304";
    const USER_ID: &str = "01890a5c-45d7-7e89-8f3a-bcf4c924f305";
    const TOKEN: &str = "ldv_ag_external-agent-token-marker";
    const IDENTITY: &str = "aws-instance-identity";

    fn context(dir: &std::path::Path, organization: Option<&str>) -> Context {
        Context {
            url: Some(url::Url::parse("https://example.test").expect("url")),
            token: Some("token".to_owned()),
            token_from_store: false,
            stored_token_url: None,
            refused_stored_token: None,
            organization: organization.map(str::to_owned),
            headers: Vec::new(),
            proxy_headers: Vec::new(),
            header_command: None,
            global_config_dir: dir.to_owned(),
            store: SessionStore::new(dir),
            verbose: 0,
            no_open: false,
            force_tty: false,
            client_tls: None,
        }
    }

    fn table(output: OutputFormat) -> TableArgs {
        TableArgs {
            output,
            column: Vec::new(),
        }
    }

    /// Records every `(method, path)` and request body and answers from a
    /// fixed table keyed by exact path (query strings included); paths the
    /// fake has no answer for surface `Unsupported` so each test observes
    /// the exact request set the command produced. Error answers are stored
    /// as status codes because [`ClientError`] is not `Clone`.
    struct FakeControlPlane {
        requests: std::sync::Mutex<Vec<(String, String)>>,
        bodies: std::sync::Mutex<Vec<Option<Value>>>,
        answers: Vec<(String, std::result::Result<Value, u16>)>,
    }

    impl FakeControlPlane {
        fn new(answers: Vec<(String, Value)>) -> Self {
            Self {
                requests: std::sync::Mutex::new(Vec::new()),
                bodies: std::sync::Mutex::new(Vec::new()),
                answers: answers
                    .into_iter()
                    .map(|(path, body)| (path, Ok(body)))
                    .collect(),
            }
        }

        fn with_errors(answers: Vec<(String, std::result::Result<Value, u16>)>) -> Self {
            Self {
                requests: std::sync::Mutex::new(Vec::new()),
                bodies: std::sync::Mutex::new(Vec::new()),
                answers,
            }
        }

        fn calls(&self) -> Vec<String> {
            self.requests
                .lock()
                .expect("lock")
                .iter()
                .map(|(_, path)| path.clone())
                .collect()
        }

        fn bodies(&self) -> Vec<Option<Value>> {
            self.bodies.lock().expect("lock").clone()
        }
    }

    #[async_trait]
    impl ControlPlane for FakeControlPlane {
        async fn send(
            &self,
            _ctx: &Context,
            method: &str,
            path: &str,
            body: Option<Value>,
        ) -> std::result::Result<Value, ClientError> {
            self.requests
                .lock()
                .expect("lock")
                .push((method.to_owned(), path.to_owned()));
            self.bodies.lock().expect("lock").push(body);
            self.answers
                .iter()
                .find(|(answer, _)| answer == path)
                .map(|(_, answer)| match answer {
                    Ok(body) => Ok(body.clone()),
                    Err(status) => Err(ClientError::Api {
                        status: *status,
                        message: format!("status {status}"),
                    }),
                })
                .unwrap_or_else(|| Err(ClientError::Unsupported(format!("unexpected {method} {path}"))))
        }
    }

    /// Credentials seam fake keyed by agent name; error answers are status
    /// codes (404 maps to the existence-hiding refusal, everything else to
    /// the status-only denial) so the fake mirrors `map_credentials_error`
    /// without cloning an error type that is deliberately not `Clone`.
    struct FakeCredentials {
        calls: std::sync::Mutex<Vec<(String, String)>>,
        answers: Vec<(String, std::result::Result<ExternalAgentCredentials, u16>)>,
    }

    impl FakeCredentials {
        fn new(answers: &[(&str, ExternalAgentCredentials)]) -> Self {
            Self {
                calls: std::sync::Mutex::new(Vec::new()),
                answers: answers
                    .iter()
                    .map(|(agent, credentials)| ((*agent).to_owned(), Ok(credentials.clone())))
                    .collect(),
            }
        }

        fn failing(agent: &str, status: u16) -> Self {
            Self {
                calls: std::sync::Mutex::new(Vec::new()),
                answers: vec![(agent.to_owned(), Err(status))],
            }
        }

        fn calls(&self) -> Vec<(String, String)> {
            self.calls.lock().expect("lock").clone()
        }
    }

    #[async_trait]
    impl CredentialsApi for FakeCredentials {
        async fn credentials(
            &self,
            workspace_id: &str,
            agent_name: &str,
        ) -> std::result::Result<ExternalAgentCredentials, CredentialsFailure> {
            self.calls
                .lock()
                .expect("lock")
                .push((workspace_id.to_owned(), agent_name.to_owned()));
            match self
                .answers
                .iter()
                .find(|(agent, _)| agent == agent_name)
                .map(|(_, answer)| answer.clone())
            {
                Some(Ok(credentials)) => Ok(credentials),
                Some(Err(404)) => Err(CredentialsFailure::Hidden {
                    workspace: workspace_id.to_owned(),
                    agent: agent_name.to_owned(),
                }),
                Some(Err(status)) => Err(CredentialsFailure::Denied {
                    workspace: workspace_id.to_owned(),
                    agent: agent_name.to_owned(),
                    status,
                }),
                None => Err(CredentialsFailure::Unavailable {
                    workspace: workspace_id.to_owned(),
                    agent: agent_name.to_owned(),
                    detail: format!("fake has no answer for agent {agent_name:?}"),
                }),
            }
        }
    }

    fn token_credentials() -> ExternalAgentCredentials {
        ExternalAgentCredentials {
            command: format!("curl -fsSL https://example.test/init-script/linux/amd64 | sh -s -- --token {TOKEN}"),
            agent_token: Some(TOKEN.to_owned()),
            identity_provider: None,
        }
    }

    fn identity_credentials() -> ExternalAgentCredentials {
        ExternalAgentCredentials {
            command: "curl -fsSL https://example.test/init-script/linux/amd64 | \
                      LIBREDEV_IDENTITY_PROVIDER=aws-instance-identity sh"
                .to_owned(),
            agent_token: None,
            identity_provider: Some(IDENTITY.to_owned()),
        }
    }

    fn scoped_list(rows: Vec<Value>) -> Value {
        json!({ "items": rows, "total": rows.len() })
    }

    fn current_user() -> Value {
        json!({ "id": USER_ID, "username": "alice" })
    }

    fn owned_workspace_row(name: &str) -> Value {
        json!({
            "id": WORKSPACE_ID,
            "name": name,
            "owner_name": "alice",
            "owner": {"id": USER_ID, "username": "alice"}
        })
    }

    fn self_workspace_answer(name: &str) -> (String, Value) {
        (
            format!("/api/v1/workspaces?owner=me&name={name}&limit=2"),
            scoped_list(vec![owned_workspace_row(name)]),
        )
    }

    fn current_user_answer() -> (String, Value) {
        ("/api/v1/users/me".to_owned(), current_user())
    }

    fn agent_row(name: &str, parent_id: Value) -> Value {
        json!({ "name": name, "parent_id": parent_id })
    }

    /// Canonical workspace view with one external-kind resource carrying the
    /// given agent rows.
    fn workspace_view(agents: Vec<Value>) -> Value {
        json!({
            "id": WORKSPACE_ID,
            "name": "metal-dev",
            "latest_build": {
                "id": BUILD_ID,
                "has_external_agent": true,
                "resources": [
                    { "kind": "libredev_external_agent", "name": "metal-host", "agents": agents }
                ],
            },
        })
    }

    fn template_page() -> (String, Value) {
        (
            format!("/api/v1/templates?organization={ORG}"),
            scoped_list(vec![json!({
                "id": TEMPLATE_ID, "name": "metal", "organization_id": ORG
            })]),
        )
    }

    fn create_answers(view: Value) -> Vec<(String, Value)> {
        let (template_path, template_page) = template_page();
        vec![
            (template_path, template_page),
            (
                "/api/v1/workspaces".to_owned(),
                json!({ "id": WORKSPACE_ID, "name": "metal-dev", "latest_build": { "id": BUILD_ID } }),
            ),
            (
                format!("/api/v1/builds/{BUILD_ID}"),
                json!({ "id": BUILD_ID, "job": { "status": "succeeded" } }),
            ),
            (
                format!("/api/v1/builds/{BUILD_ID}/logs?follow=false&after=0"),
                json!([]),
            ),
            (format!("/api/v1/workspaces/{WORKSPACE_ID}"), view),
        ]
    }

    #[test]
    fn agent_suffix_splits_only_on_a_non_empty_dot() {
        assert_eq!(split_agent_reference("dev"), ("dev".to_owned(), None));
        assert_eq!(
            split_agent_reference("alice/dev"),
            ("alice/dev".to_owned(), None)
        );
        assert_eq!(
            split_agent_reference("alice/dev.metal"),
            ("alice/dev".to_owned(), Some("metal".to_owned()))
        );
        assert_eq!(
            split_agent_reference("dev.metal"),
            ("dev".to_owned(), Some("metal".to_owned()))
        );
        // Empty sides keep the whole reference so the resolver reports the
        // malformed reference honestly instead of inventing an agent.
        assert_eq!(split_agent_reference(".metal"), (".metal".to_owned(), None));
        assert_eq!(split_agent_reference("dev."), ("dev.".to_owned(), None));
    }

    #[test]
    fn clap_grammar_carries_the_verbs_aliases_and_flags() {
        // The visible aliases the root integration will expose (`ls`,
        // `instructions`) parse through the standalone seam today.
        let action = parse_from(["external-workspaces", "ls"]).expect("`ls` alias parses");
        assert!(
            matches!(
                action,
                ExternalWorkspacesCommand::List {
                    owner: None,
                    after: None,
                    ..
                }
            ),
            "{action:?}"
        );
        let action = parse_from(["external-workspaces", "instructions", "metal-dev.metal"])
            .expect("`instructions` alias parses");
        assert!(matches!(
            action,
            ExternalWorkspacesCommand::AgentInstructions { ref workspace, .. }
                if workspace == "metal-dev.metal"
        ));
        let action = parse_from(["external-workspaces", "agent-instructions", "alice/dev"])
            .expect("kebab-case verb parses");
        assert!(matches!(
            action,
            ExternalWorkspacesCommand::AgentInstructions { ref workspace, .. }
                if workspace == "alice/dev"
        ));

        let action =
            parse_from(["external-workspaces", "create", "metal-dev", "--template", "metal",
                "--var", "region=eu", "--no-wait"])
            .expect("create grammar parses");
        assert!(
            matches!(
                &action,
                ExternalWorkspacesCommand::Create {
                    name,
                    template,
                    var,
                    no_wait: true,
                    ..
                } if name == "metal-dev"
                    && template == "metal"
                    && var == &["region=eu".to_owned()]
            ),
            "{action:?}"
        );
        let action = parse_from([
            "external-workspaces",
            "list",
            "--owner",
            "alice",
            "--after",
            "c5",
            "--output",
            "json",
        ])
        .expect("owner/after/output parse");
        assert!(matches!(
            &action,
            ExternalWorkspacesCommand::List {
                owner: Some(owner),
                after: Some(after),
                table,
            } if owner == "alice" && after == "c5" && table.output == OutputFormat::Json
        ));

        // A missing verb and an unknown verb are usage errors, never a
        // silent fall-through; `create` without a template cannot guess.
        assert!(parse_from(["external-workspaces"]).is_err());
        assert!(parse_from(["external-workspaces", "destroy"]).is_err());
        assert!(parse_from(["external-workspaces", "create", "x"]).is_err());
    }

    #[test]
    fn auth_type_preserves_token_versus_identity_answers() {
        assert_eq!(auth_type_name(&token_credentials()).expect("token"), "token");
        assert_eq!(
            auth_type_name(&identity_credentials()).expect("identity"),
            "instance_identity"
        );
        let both = ExternalAgentCredentials {
            command: "install".to_owned(),
            agent_token: Some(TOKEN.to_owned()),
            identity_provider: Some(IDENTITY.to_owned()),
        };
        assert!(auth_type_name(&both).is_err(), "both keys is a contract violation");
        let neither = ExternalAgentCredentials {
            command: "install".to_owned(),
            agent_token: None,
            identity_provider: None,
        };
        assert!(auth_type_name(&neither).is_err(), "neither key is a contract violation");
    }

    #[test]
    fn instruction_json_keeps_the_server_key_discipline() {
        let item = Instruction {
            workspace: "metal-dev".to_owned(),
            agent: "metal".to_owned(),
            credentials: token_credentials(),
        };
        let value = item.to_json().expect("token answer renders");
        assert_eq!(value["auth_type"], json!("token"));
        assert_eq!(value["agent_token"], json!(TOKEN));
        assert_eq!(value["workspace"], json!("metal-dev"));
        assert_eq!(value["agent"], json!("metal"));
        assert!(value.get("identity_provider").is_none(), "no identity key on a token answer");

        let item = Instruction {
            workspace: "metal-dev".to_owned(),
            agent: "metal".to_owned(),
            credentials: identity_credentials(),
        };
        let value = item.to_json().expect("identity answer renders");
        assert_eq!(value["auth_type"], json!("instance_identity"));
        assert_eq!(value["identity_provider"], json!(IDENTITY));
        assert!(value.get("agent_token").is_none(), "no token key on an identity answer");
    }

    #[tokio::test]
    async fn create_waits_then_prints_instructions_over_the_exact_request_set() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some(ORG));
        let cp = FakeControlPlane::new(create_answers(workspace_view(vec![agent_row(
            "metal",
            Value::Null,
        )])));
        let credentials = FakeCredentials::new(&[("metal", token_credentials())]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        create(
            "metal-dev",
            "metal",
            &[],
            false,
            &table(OutputFormat::Table),
            &cp,
            &ctx,
            &credentials,
            &mut out,
            &mut err,
        )
        .await
        .expect("create succeeds");

        // Wire contract: scoped template lookup, ordinary create body, build
        // poll, log drain, terminal status re-check, canonical workspace
        // read — and nothing else.
        assert_eq!(
            cp.calls(),
            vec![
                format!("/api/v1/templates?organization={ORG}"),
                "/api/v1/workspaces".to_owned(),
                format!("/api/v1/builds/{BUILD_ID}"),
                format!("/api/v1/builds/{BUILD_ID}/logs?follow=false&after=0"),
                format!("/api/v1/builds/{BUILD_ID}"),
                format!("/api/v1/workspaces/{WORKSPACE_ID}"),
            ]
        );
        let bodies = cp.bodies();
        assert_eq!(
            bodies[1],
            Some(json!({
                "name": "metal-dev",
                "template_id": TEMPLATE_ID,
                "parameters": [],
            })),
            "the create body carries the resolved organization-safe template id"
        );
        assert_eq!(
            credentials.calls(),
            vec![(WORKSPACE_ID.to_owned(), "metal".to_owned())]
        );
        let out = String::from_utf8(out).expect("utf8 stdout");
        let err = String::from_utf8(err).expect("utf8 stderr");
        assert!(out.contains("To attach the external agent to workspace"), "{out}");
        // The explicitly requested output carries the secret; the note on
        // stderr flags it without repeating it.
        assert!(out.contains(TOKEN), "instructions must carry the install command");
        assert!(err.contains("treat them like passwords"), "{err}");
        assert!(!err.contains(TOKEN), "stderr never carries the token: {err}");
    }

    #[tokio::test]
    async fn create_json_output_is_an_array_of_instruction_objects() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some(ORG));
        let cp = FakeControlPlane::new(create_answers(workspace_view(vec![agent_row(
            "metal",
            Value::Null,
        )])));
        let credentials = FakeCredentials::new(&[("metal", token_credentials())]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        create(
            "metal-dev",
            "metal",
            &[],
            false,
            &table(OutputFormat::Json),
            &cp,
            &ctx,
            &credentials,
            &mut out,
            &mut err,
        )
        .await
        .expect("create succeeds");
        let body: Value = serde_json::from_slice(&out).expect("json stdout");
        let items = body.as_array().expect("create renders an array");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["auth_type"], json!("token"));
        assert_eq!(items[0]["workspace"], json!("metal-dev"));
        assert_eq!(items[0]["agent"], json!("metal"));
        assert!(items[0].get("identity_provider").is_none());
        // JSON consumers get the secret on stdout only; no stderr note.
        let err = String::from_utf8(err).expect("utf8 stderr");
        assert!(!err.contains("password"), "{err}");
    }

    #[tokio::test]
    async fn create_reports_honestly_when_the_build_carries_no_external_agent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some(ORG));
        let mut view = workspace_view(vec![agent_row("metal", Value::Null)]);
        view["latest_build"]["has_external_agent"] = json!(false);
        view["latest_build"]["resources"] = json!([
            { "kind": "docker_container", "name": "dev", "agents": [] }
        ]);
        let cp = FakeControlPlane::new(create_answers(view));
        let credentials = FakeCredentials::new(&[]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let error = create(
            "metal-dev",
            "metal",
            &[],
            false,
            &table(OutputFormat::Table),
            &cp,
            &ctx,
            &credentials,
            &mut out,
            &mut err,
        )
        .await
        .expect_err("a non-external template is an honest failure");
        let message = error.to_string();
        assert!(message.contains("no external agent"), "{message}");
        assert!(message.contains("libredev_external_agent"), "{message}");
        // The workspace really was created (the API has no template-level
        // external-agent precheck today) and no credentials were requested.
        assert!(
            cp.calls()
                .contains(&"/api/v1/workspaces".to_owned()),
            "the create was submitted before the honest refusal"
        );
        assert!(credentials.calls().is_empty(), "{:?}", credentials.calls());
    }

    #[tokio::test]
    async fn create_no_wait_points_at_agent_instructions_without_secrets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), Some(ORG));
        let (template_path, template_page) = template_page();
        let cp = FakeControlPlane::new(vec![
            (template_path, template_page),
            (
                "/api/v1/workspaces".to_owned(),
                json!({ "id": WORKSPACE_ID, "name": "metal-dev", "latest_build": { "id": BUILD_ID } }),
            ),
        ]);
        let credentials = FakeCredentials::new(&[]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        create(
            "metal-dev",
            "metal",
            &[],
            true,
            &table(OutputFormat::Table),
            &cp,
            &ctx,
            &credentials,
            &mut out,
            &mut err,
        )
        .await
        .expect("no-wait returns after enqueue");
        assert_eq!(
            cp.calls(),
            vec![
                format!("/api/v1/templates?organization={ORG}"),
                "/api/v1/workspaces".to_owned(),
            ],
            "no-wait never polls or fetches credentials"
        );
        assert!(credentials.calls().is_empty());
        let err = String::from_utf8(err).expect("utf8 stderr");
        assert!(err.contains("agent-instructions"), "{err}");
    }

    fn agent_instructions_answers() -> Vec<(String, Value)> {
        vec![
            self_workspace_answer("metal-dev"),
            current_user_answer(),
            (
                format!("/api/v1/workspaces/{WORKSPACE_ID}"),
                workspace_view(vec![agent_row("metal", Value::Null)]),
            ),
        ]
    }

    #[tokio::test]
    async fn agent_instructions_token_answer_preserves_the_token_shape() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let answers = agent_instructions_answers();
        let me: crate::client::Whoami =
            serde_json::from_value(answers[1].1.clone()).expect("typed current-user answer");
        let owner = &answers[0].1["items"][0]["owner"];
        assert_eq!(me.id.as_deref(), Some(USER_ID));
        assert_eq!(me.username, "alice");
        assert_eq!(owner["id"].as_str(), me.id.as_deref());
        assert_eq!(owner["username"].as_str(), Some(me.username.as_str()));
        let cp = FakeControlPlane::new(answers);
        let credentials = FakeCredentials::new(&[("metal", token_credentials())]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        agent_instructions(
            "metal-dev",
            &table(OutputFormat::Json),
            &cp,
            &ctx,
            &credentials,
            &mut out,
            &mut err,
        )
        .await
        .expect("instructions render");
        assert_eq!(
            cp.calls(),
            vec![
                "/api/v1/workspaces?owner=me&name=metal-dev&limit=2".to_owned(),
                "/api/v1/users/me".to_owned(),
                format!("/api/v1/workspaces/{WORKSPACE_ID}"),
            ]
        );
        assert_eq!(
            credentials.calls(),
            vec![(WORKSPACE_ID.to_owned(), "metal".to_owned())]
        );
        let body: Value = serde_json::from_slice(&out).expect("json stdout");
        assert_eq!(body["auth_type"], json!("token"));
        assert_eq!(body["agent_token"], json!(TOKEN));
        assert!(body.get("identity_provider").is_none());
    }

    #[tokio::test]
    async fn agent_instructions_identity_answer_carries_no_token_key_or_note() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = FakeControlPlane::new(agent_instructions_answers());
        let credentials = FakeCredentials::new(&[("metal", identity_credentials())]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        agent_instructions(
            "metal-dev",
            &table(OutputFormat::Table),
            &cp,
            &ctx,
            &credentials,
            &mut out,
            &mut err,
        )
        .await
        .expect("identity instructions render");
        let out = String::from_utf8(out).expect("utf8 stdout");
        let err = String::from_utf8(err).expect("utf8 stderr");
        assert!(out.contains("aws-instance-identity"), "{out}");
        assert!(!out.contains(TOKEN), "an identity answer has no token: {out}");
        assert!(
            !err.contains("password"),
            "a token-free answer gets no false secret warning: {err}"
        );
    }

    #[tokio::test]
    async fn agent_instructions_send_the_canonical_agent_spelling() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = FakeControlPlane::new(agent_instructions_answers());
        let credentials = FakeCredentials::new(&[("metal", token_credentials())]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        agent_instructions(
            "metal-dev.METAL",
            &table(OutputFormat::Json),
            &cp,
            &ctx,
            &credentials,
            &mut out,
            &mut err,
        )
        .await
        .expect("case-insensitive selection");
        // The user's spelling only selected; the route got the wire row.
        assert_eq!(
            credentials.calls(),
            vec![(WORKSPACE_ID.to_owned(), "metal".to_owned())]
        );
        assert_eq!(
            cp.calls()[0],
            "/api/v1/workspaces?owner=me&name=metal-dev&limit=2"
        );
    }

    #[tokio::test]
    async fn explicit_owner_keeps_the_existing_request_count_and_skips_identity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let list_path = "/api/v1/workspaces?owner=alice&name=metal-dev&limit=2".to_owned();
        let detail_path = format!("/api/v1/workspaces/{WORKSPACE_ID}");
        // Deliberately no /users/me answer: an identity request would fail this
        // explicit-owner flow instead of being silently accepted by the fake.
        let cp = FakeControlPlane::new(vec![
            (
                list_path.clone(),
                scoped_list(vec![owned_workspace_row("metal-dev")]),
            ),
            (
                detail_path.clone(),
                workspace_view(vec![agent_row("metal", Value::Null)]),
            ),
        ]);
        let credentials = FakeCredentials::new(&[("metal", token_credentials())]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        agent_instructions(
            "alice/metal-dev",
            &table(OutputFormat::Json),
            &cp,
            &ctx,
            &credentials,
            &mut out,
            &mut err,
        )
        .await
        .expect("explicit-owner instructions render without identity");
        assert_eq!(cp.calls(), vec![list_path, detail_path]);
        assert_eq!(
            credentials.calls(),
            vec![(WORKSPACE_ID.to_owned(), "metal".to_owned())]
        );
    }

    #[tokio::test]
    async fn wrong_name_and_empty_self_pages_skip_identity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        for (name, page) in [
            ("missing", scoped_list(vec![owned_workspace_row("other")])),
            ("empty", scoped_list(vec![])),
        ] {
            let list_path = format!("/api/v1/workspaces?owner=me&name={name}&limit=2");
            // No identity answer is mounted. The expected NotFound therefore
            // proves these no-candidate pages never attempt /users/me.
            let cp = FakeControlPlane::new(vec![(list_path.clone(), page)]);
            let credentials = FakeCredentials::new(&[]);
            let mut out = Vec::new();
            let mut err = Vec::new();
            let error = agent_instructions(
                name,
                &table(OutputFormat::Json),
                &cp,
                &ctx,
                &credentials,
                &mut out,
                &mut err,
            )
            .await
            .expect_err("a page without a verifiable name candidate is a miss");
            assert!(error.to_string().contains("no workspace"), "{error}");
            assert_eq!(cp.calls(), vec![list_path]);
            assert!(credentials.calls().is_empty());
        }
    }

    #[tokio::test]
    async fn agent_instructions_refuse_child_agents_and_name_collisions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);

        // Child-only match: child agents report through their parent.
        let answers: Vec<(String, Value)> = vec![
            self_workspace_answer("metal-dev"),
            current_user_answer(),
            (
                format!("/api/v1/workspaces/{WORKSPACE_ID}"),
                workspace_view(vec![
                    agent_row("metal", Value::Null),
                    agent_row("metal-child", json!(WORKSPACE_ID)),
                ]),
            ),
        ];
        let cp = FakeControlPlane::new(answers);
        let credentials = FakeCredentials::new(&[("metal", token_credentials())]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let error = agent_instructions(
            "metal-dev.metal-child",
            &table(OutputFormat::Json),
            &cp,
            &ctx,
            &credentials,
            &mut out,
            &mut err,
        )
        .await
        .expect_err("a child agent has no install command");
        assert!(error.to_string().contains("child agent"), "{error}");
        assert!(credentials.calls().is_empty());

        // Root/child name collision: the route is keyed by name, so the CLI
        // refuses to guess which row the deployment would answer.
        let answers: Vec<(String, Value)> = vec![
            self_workspace_answer("metal-dev"),
            current_user_answer(),
            (
                format!("/api/v1/workspaces/{WORKSPACE_ID}"),
                workspace_view(vec![
                    agent_row("metal", Value::Null),
                    agent_row("Metal", json!(WORKSPACE_ID)),
                ]),
            ),
        ];
        let cp = FakeControlPlane::new(answers);
        let credentials = FakeCredentials::new(&[("metal", token_credentials())]);
        let error = agent_instructions(
            "metal-dev.metal",
            &table(OutputFormat::Json),
            &cp,
            &ctx,
            &credentials,
            &mut out,
            &mut err,
        )
        .await
        .expect_err("a root/child collision is ambiguity, not a guess");
        assert!(error.to_string().contains("ambiguous"), "{error}");
        assert!(credentials.calls().is_empty());
    }

    #[tokio::test]
    async fn agent_instructions_require_a_selector_when_several_roots_exist() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let answers: Vec<(String, Value)> = vec![
            self_workspace_answer("metal-dev"),
            current_user_answer(),
            (
                format!("/api/v1/workspaces/{WORKSPACE_ID}"),
                workspace_view(vec![
                    agent_row("metal", Value::Null),
                    agent_row("rack", Value::Null),
                ]),
            ),
        ];
        let cp = FakeControlPlane::new(answers);
        let credentials = FakeCredentials::new(&[]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let error = agent_instructions(
            "metal-dev",
            &table(OutputFormat::Table),
            &cp,
            &ctx,
            &credentials,
            &mut out,
            &mut err,
        )
        .await
        .expect_err("several roots require an explicit selector");
        let message = error.to_string();
        assert!(message.contains("metal (root)"), "{message}");
        assert!(message.contains("rack (root)"), "{message}");
        assert!(message.contains(".agent"), "{message}");
        assert!(credentials.calls().is_empty());
    }

    #[tokio::test]
    async fn credentials_404_keeps_the_existence_hiding_message() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = FakeControlPlane::new(agent_instructions_answers());
        let credentials = FakeCredentials::failing("metal", 404);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let error = agent_instructions(
            "metal-dev",
            &table(OutputFormat::Table),
            &cp,
            &ctx,
            &credentials,
            &mut out,
            &mut err,
        )
        .await
        .expect_err("a 404 refuses without guessing");
        let message = error.to_string();
        // The message names all three indistinguishable reasons — exactly
        // what the server refuses to distinguish — and never a body.
        assert!(message.contains("may not connect"), "{message}");
        assert!(message.contains("same 404"), "{message}");
        assert!(!message.contains(TOKEN), "{message}");
    }

    #[tokio::test]
    async fn workspace_existence_hiding_survives_the_command_layer() {
        // A digit-leading UUID cannot be a legal workspace name, so the
        // hidden row's 404 surfaces verbatim after exactly one read: the
        // command adds no name retry and no extra probing.
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = FakeControlPlane::with_errors(vec![(
            format!("/api/v1/workspaces/{WORKSPACE_ID}"),
            Err(404),
        )]);
        let credentials = FakeCredentials::new(&[]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let error = agent_instructions(
            WORKSPACE_ID,
            &table(OutputFormat::Table),
            &cp,
            &ctx,
            &credentials,
            &mut out,
            &mut err,
        )
        .await
        .expect_err("the hidden 404 stays hidden");
        // `resolve_workspace_id` boxes `WorkspaceResolutionError` (whose
        // `Failed` variant is `#[error(transparent)]`), so the original
        // `ClientError` travels the cause chain rather than the outer type.
        let survived = error
            .chain()
            .filter_map(|cause| cause.downcast_ref::<ClientError>())
            .any(|cause| matches!(cause, ClientError::Api { status: 404, .. }));
        assert!(survived, "the original 404 must survive the chain: {error}");
        assert_eq!(cp.calls(), vec![format!("/api/v1/workspaces/{WORKSPACE_ID}")]);
        assert!(credentials.calls().is_empty());
    }

    #[test]
    fn credential_error_mapping_never_reflects_a_response_body() {
        // A non-404 with an undecodable body reports the status only; the
        // raw body (which could echo anything) must not ride the message.
        let mapped = map_credentials_error(
            WORKSPACE_ID,
            "metal",
            libredev_client::Error::Status {
                status: 500,
                body: format!(r#"{{"leaked":"{TOKEN}"}}"#),
            },
        );
        let message = mapped.to_string();
        assert!(message.contains("HTTP 500"), "{message}");
        assert!(!message.contains(TOKEN), "the body was reflected: {message}");

        // An envelope 404 (or an envelope 403 from a misbehaving server)
        // keeps the fixed vocabulary; only the status travels for non-404s.
        let envelope = libredev_client::types::ApiError {
            message: "Resource not found or you do not have access to this resource".to_owned(),
            detail: None,
            validations: Vec::new(),
            code: libredev_client::types::ErrorCode::NotFound,
            request_id: "req-1".to_owned(),
        };
        assert!(matches!(
            map_credentials_error(
                WORKSPACE_ID,
                "metal",
                libredev_client::Error::Api {
                    status: 404,
                    error: envelope.clone()
                },
            ),
            CredentialsFailure::Hidden { .. }
        ));
        let denied = map_credentials_error(
            WORKSPACE_ID,
            "metal",
            libredev_client::Error::Api {
                status: 403,
                error: envelope.clone(),
            },
        );
        let message = denied.to_string();
        assert!(message.contains("HTTP 403"), "{message}");
        assert!(!message.contains("req-1"), "the envelope must not travel: {message}");
        assert!(matches!(
            map_credentials_error(
                WORKSPACE_ID,
                "metal",
                libredev_client::Error::Unsupported {
                    endpoint: "GET /x",
                    reason: "not mounted",
                },
            ),
            CredentialsFailure::Unavailable { .. }
        ));
    }

    fn external_row(id: &str, name: &str) -> Value {
        json!({
            "id": id, "name": name,
            "latest_build": { "id": BUILD_ID, "has_external_agent": true, "resources": [] },
        })
    }

    fn ordinary_row(id: &str, name: &str) -> Value {
        json!({
            "id": id, "name": name,
            "latest_build": {
                "id": BUILD_ID, "has_external_agent": false,
                "resources": [{ "kind": "docker_container", "name": "dev", "agents": [] }],
            },
        })
    }

    fn coder_spelled_row(id: &str, name: &str) -> Value {
        json!({
            "id": id, "name": name,
            "latest_build": {
                "id": BUILD_ID,
                "resources": [
                    { "kind": "coder_external_agent", "name": "bridge", "agents": [] }
                ],
            },
        })
    }

    #[test]
    fn list_page_path_always_includes_the_external_agent_filter() {
        assert_eq!(
            list_page_path(None, None),
            "/api/v1/workspaces?limit=200&has_external_agent=true"
        );
        assert_eq!(
            list_page_path(Some("alice smith"), Some("cursor/+")),
            concat!(
                "/api/v1/workspaces?limit=200&has_external_agent=true",
                "&owner=alice+smith&after=cursor%2F%2B"
            )
        );
    }

    #[tokio::test]
    async fn list_adopts_server_filter_on_every_page_and_retains_local_defense() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = FakeControlPlane::new(vec![
            (
                "/api/v1/workspaces?limit=200&has_external_agent=true".to_owned(),
                json!({
                    "items": [external_row("w1", "metal-a"), ordinary_row("w2", "cloud")],
                    "next_cursor": "c1",
                }),
            ),
            (
                concat!(
                    "/api/v1/workspaces?limit=200&has_external_agent=true",
                    "&after=c1"
                )
                .to_owned(),
                json!({ "items": [coder_spelled_row("w3", "metal-b")], "next_cursor": null }),
            ),
        ]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = list(
            None,
            None,
            &table(OutputFormat::Json),
            &cp,
            &ctx,
            &mut out,
            &mut err,
        )
        .await
        .expect("list succeeds");
        assert_eq!(code, EXIT_OK);
        assert_eq!(
            cp.calls(),
            vec![
                "/api/v1/workspaces?limit=200&has_external_agent=true".to_owned(),
                concat!(
                    "/api/v1/workspaces?limit=200&has_external_agent=true",
                    "&after=c1"
                )
                .to_owned(),
            ],
            "exactly one filtered cursor hop; local defense removes the ordinary row"
        );
        let body: Value = serde_json::from_slice(&out).expect("json stdout");
        let items = body["items"].as_array().expect("items array");
        assert_eq!(items.len(), 2, "ordinary workspaces never appear");
        assert_eq!(items[0]["id"], json!("w1"));
        assert_eq!(items[1]["id"], json!("w3"));
        assert_eq!(body["truncated"], json!(false));
        assert_eq!(body["next_cursor"], Value::Null);
        let err = String::from_utf8(err).expect("utf8 stderr");
        assert!(err.is_empty(), "a complete scan warns about nothing: {err}");
    }

    #[tokio::test]
    async fn list_reports_honest_truncation_at_the_page_ceiling() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        // Every page advertises another cursor, so the scan can only stop by
        // hitting its page budget; the last cursor must come back verbatim.
        let mut answers: Vec<(String, Value)> = vec![(
            "/api/v1/workspaces?limit=200&has_external_agent=true".to_owned(),
            json!({ "items": [external_row("w1", "metal-a")], "next_cursor": "c1" }),
        )];
        for page in 2..=MAX_LIST_PAGES {
            answers.push((
                format!(
                    "/api/v1/workspaces?limit=200&has_external_agent=true&after=c{}",
                    page - 1
                ),
                json!({ "items": [], "next_cursor": format!("c{page}") }),
            ));
        }
        let cp = FakeControlPlane::new(answers);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = list(
            None,
            None,
            &table(OutputFormat::Json),
            &cp,
            &ctx,
            &mut out,
            &mut err,
        )
        .await
        .expect("a truncated scan is still success with an honest report");
        assert_eq!(code, EXIT_OK);
        assert_eq!(
            cp.calls().len(),
            MAX_LIST_PAGES,
            "the scan never exceeds its page budget: {:?}",
            cp.calls()
        );
        let body: Value = serde_json::from_slice(&out).expect("json stdout");
        assert_eq!(body["truncated"], json!(true));
        assert_eq!(body["next_cursor"], json!(format!("c{MAX_LIST_PAGES}")));
        let err = String::from_utf8(err).expect("utf8 stderr");
        assert!(err.contains("--after"), "{err}");
        assert!(err.contains(&format!("c{MAX_LIST_PAGES}")), "{err}");
    }

    #[tokio::test]
    async fn list_passes_filter_owner_and_after_into_the_keyset_query() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = FakeControlPlane::new(vec![(
            concat!(
                "/api/v1/workspaces?limit=200&has_external_agent=true",
                "&owner=alice&after=seed"
            )
            .to_owned(),
            json!({ "items": [external_row("w1", "metal-a")], "next_cursor": null }),
        )]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        list(
            Some("alice"),
            Some("seed"),
            &table(OutputFormat::Json),
            &cp,
            &ctx,
            &mut out,
            &mut err,
        )
        .await
        .expect("owner-scoped scan");
        assert_eq!(
            cp.calls(),
            vec![concat!(
                "/api/v1/workspaces?limit=200&has_external_agent=true",
                "&owner=alice&after=seed"
            )
            .to_owned()]
        );
    }

    #[tokio::test]
    async fn list_surfaces_authorization_denials_verbatim() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = FakeControlPlane::with_errors(vec![(
            "/api/v1/workspaces?limit=200&has_external_agent=true".to_owned(),
            Err(403),
        )]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        let error = list(
            None,
            None,
            &table(OutputFormat::Json),
            &cp,
            &ctx,
            &mut out,
            &mut err,
        )
        .await
        .expect_err("a 403 is not a truncation or an empty list");
        assert!(
            matches!(
                error.downcast_ref::<ClientError>(),
                Some(ClientError::Api { status: 403, .. })
            ),
            "the denial stays on the error chain: {error}"
        );
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn empty_listing_nudges_without_inventing_rows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ctx = context(dir.path(), None);
        let cp = FakeControlPlane::new(vec![(
            "/api/v1/workspaces?limit=200&has_external_agent=true".to_owned(),
            json!({ "items": [ordinary_row("w1", "cloud")], "next_cursor": null }),
        )]);
        let mut out = Vec::new();
        let mut err = Vec::new();
        list(
            None,
            None,
            &table(OutputFormat::Table),
            &cp,
            &ctx,
            &mut out,
            &mut err,
        )
        .await
        .expect("an empty complete list succeeds");
        assert!(out.is_empty(), "an empty table prints nothing");
        let err = String::from_utf8(err).expect("utf8 stderr");
        assert!(err.contains("external-workspaces create"), "{err}");
    }

    #[test]
    fn external_detection_accepts_the_flag_or_either_resource_spelling() {
        assert!(is_external_workspace(&external_row("w1", "a")));
        assert!(is_external_workspace(&coder_spelled_row("w2", "b")));
        assert!(!is_external_workspace(&ordinary_row("w3", "c")));
        assert!(
            !is_external_workspace(&json!({ "id": "w4", "name": "d" })),
            "a row without a latest build is not external"
        );
    }
}
