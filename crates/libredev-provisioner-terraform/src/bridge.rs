//! Implementation of the checkpointed daemon-side provisioner contract.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Instant;

use async_trait::async_trait;
use libredev_proto::provisioner::v1 as pb;
use libredev_provisionerd::{Provisioner, ProvisionerError, ProvisionerResult, ProvisionerSession};
use serde_json::Value;
use tempfile::TempDir;
use tokio::sync::Mutex;

use crate::diff::{self, ChangeAction};
use crate::env::{JobContext, ParameterValue, Transition};
use crate::error::{Error, Result};
use crate::extract::{self, Agent, Extracted, Resource, Script};
use crate::params::{self, TagAnalysis, TemplateVariable};
use crate::provider;
use crate::runner::{self, CancelToken, LogSink, PLAN_FILENAME, RunOpts, Runner, STATE_FILENAME};
use crate::tfjson::{Plan, State, Values};
use crate::version::{CliVersion, Product, ResolvedBinary, discover};

/// Bundled provider binary and package hashes delivered to each job directory.
#[derive(Debug, Clone)]
pub struct ProviderBundle {
    /// Provider version written to the mirror and lockfile.
    pub version: String,
    /// Provider executable copied into the filesystem mirror.
    pub binary_source: PathBuf,
    /// Package hashes written to `.terraform.lock.hcl`. An empty list skips
    /// the lockfile preseed: `OpenTofu` installs a raw-binary mirror
    /// "unauthenticated" and records its locally computed checksum itself
    /// (spec 20 section 5.4; the golden-path mirror layout has no
    /// distributable zip to hash), so the composed-daemon bundle stays
    /// empty-hashed on purpose.
    pub hashes: Vec<String>,
    /// Additional filesystem-mirror directory served to every job (the
    /// provisionerd image bakes third-party providers, e.g.
    /// `kreuzwerker/docker`, under `LIBREDEV_PROVIDER_MIRROR_DIR` so job
    /// `init` never depends on a public registry).
    pub extra_mirror_dir: Option<PathBuf>,
}

struct BridgeInner {
    runner: Runner,
    product: Product,
    version: CliVersion,
    locks: Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>,
}

impl BridgeInner {
    async fn job_lock(&self, job_dir: &Path) -> tokio::sync::OwnedMutexGuard<()> {
        let mut map = self.locks.lock().await;
        let lock = map.get(job_dir).and_then(Weak::upgrade).unwrap_or_else(|| {
            let lock = Arc::new(Mutex::new(()));
            map.insert(job_dir.to_path_buf(), Arc::downgrade(&lock));
            lock
        });
        lock.lock_owned().await
    }
}

/// OpenTofu/Terraform bridge; cheap to clone.
#[derive(Clone)]
pub struct TerraformBridge {
    inner: Arc<BridgeInner>,
    provider: Option<ProviderBundle>,
}

impl TerraformBridge {
    /// Resolve `LIBREDEV_TOFU_BIN` or search `PATH`, enforcing version floors.
    ///
    /// # Errors
    ///
    /// Returns an error when no supported binary can be resolved.
    pub async fn discover(explicit: Option<PathBuf>) -> Result<Self> {
        let resolved = discover(explicit.as_deref()).await?;
        Ok(Self::from_binary(resolved))
    }

    /// Build a bridge around an already-resolved binary.
    #[must_use]
    pub fn from_binary(resolved: ResolvedBinary) -> Self {
        Self {
            inner: Arc::new(BridgeInner {
                runner: Runner::new(resolved.path),
                product: resolved.product,
                version: resolved.version,
                locks: Mutex::new(HashMap::new()),
            }),
            provider: None,
        }
    }

    /// Enable bundled provider delivery for subsequently created sessions.
    #[must_use]
    pub fn with_provider(mut self, provider: ProviderBundle) -> Self {
        self.provider = Some(provider);
        self
    }

    /// Which CLI product the binary implements.
    #[must_use]
    pub fn product(&self) -> Product {
        self.inner.product
    }

    /// Resolved CLI version.
    #[must_use]
    pub fn version(&self) -> CliVersion {
        self.inner.version
    }
}

#[async_trait]
impl Provisioner for TerraformBridge {
    async fn session(&self, cfg: pb::Config) -> Box<dyn ProvisionerSession> {
        let verbose = matches!(
            cfg.provisioner_log_level(),
            pb::LogLevel::Trace | pb::LogLevel::Debug
        );
        Box::new(TerraformSession {
            inner: Arc::clone(&self.inner),
            provider: self.provider.clone(),
            ctx: JobContext {
                template_id: nonempty(cfg.template_id),
                template_version_id: nonempty(cfg.template_version_id),
                verbose,
                ..Default::default()
            },
            job: None,
            initialized: false,
            planned: None,
            applied: None,
        })
    }
}

struct JobDirectory {
    tempdir: TempDir,
}

impl JobDirectory {
    fn path(&self) -> &Path {
        self.tempdir.path()
    }
}

/// One job's session against the bridge binary.
pub struct TerraformSession {
    inner: Arc<BridgeInner>,
    provider: Option<ProviderBundle>,
    ctx: JobContext,
    job: Option<JobDirectory>,
    initialized: bool,
    planned: Option<Values>,
    applied: Option<Values>,
}

impl TerraformSession {
    /// Current job directory, available after a successful init starts.
    #[must_use]
    pub fn job_dir(&self) -> Option<&Path> {
        self.job.as_ref().map(JobDirectory::path)
    }

    fn job_path(&self) -> Result<PathBuf> {
        self.job
            .as_ref()
            .map(|job| job.path().to_path_buf())
            .ok_or_else(|| Error::Config("init has not created a job directory".into()))
    }

    fn require_init(&self) -> Result<()> {
        if self.initialized {
            Ok(())
        } else {
            Err(Error::Config("init must complete before this stage".into()))
        }
    }

    async fn run(
        &self,
        args: Vec<String>,
        stage: &str,
        allowed_exit_codes: Vec<i32>,
        log_stdout: bool,
        log: &LogSink,
        cancel: &CancelToken,
    ) -> Result<runner::RunOutput> {
        let job_dir = self.job_path()?;
        let _guard = self.inner.job_lock(&job_dir).await;
        let opts = RunOpts {
            args,
            env: self.ctx.build_env(),
            secrets: self.ctx.secrets(),
            log_stdout,
            allowed_exit_codes,
            timeout: None,
            stage: stage.to_string(),
        };
        self.inner
            .runner
            .run(&job_dir, &opts, Some(log), cancel)
            .await
    }

    async fn init_inner(
        &mut self,
        req: pb::InitRequest,
        log: &LogSink,
        cancel: &CancelToken,
    ) -> Result<pb::InitComplete> {
        if self.initialized {
            return Err(Error::Config("init may only run once per session".into()));
        }
        let job = JobDirectory {
            tempdir: tempfile::tempdir()?,
        };
        crate::archive::extract(&req.template_source_archive, job.path())?;
        validate_backends(job.path())?;
        if let Some(bundle) = &self.provider {
            let mirror = job.path().join(".libredev-provider");
            let config = provider::materialize(
                &mirror,
                &bundle.version,
                &bundle.binary_source,
                bundle.extra_mirror_dir.as_deref(),
            )?;
            if !bundle.hashes.is_empty() {
                provider::preseed_lockfile(job.path(), &bundle.version, &bundle.hashes)?;
            }
            self.ctx.tf_cli_config_file = Some(config);
        }
        self.job = Some(job);
        let job_path = self.job_path()?;
        let lock_path = job_path.join(".terraform.lock.hcl");
        let lock_before = std::fs::read(&lock_path).ok();
        let started = Instant::now();
        self.run(
            runner::argv_init_for(self.inner.version),
            "init",
            Vec::new(),
            true,
            log,
            cancel,
        )
        .await?;
        let lock_after = std::fs::read(&lock_path).ok();
        // Creating the lockfile on a fresh init is the normal unauthenticated
        // mirror install; only a lockfile that already existed (a committed
        // pin or a preseed) must survive init untouched.
        if lock_before.is_some() && lock_before != lock_after {
            send_log(
                log,
                "init",
                pb::LogLevel::Warn,
                "init modified .terraform.lock.hcl; review the bundled provider hashes".into(),
            )
            .await?;
        }
        let modules = read_modules(&job_path)?;
        let archive = if req.omit_module_files {
            None
        } else {
            crate::archive::create_module_archive(&job_path)?
        };
        // The daemon transport owns UploadFile; the session only hands over
        // bytes plus their hash and never a FileRef that was never uploaded.
        let (module_archive, module_files_hash) =
            archive.map_or_else(|| (Vec::new(), Vec::new()), |a| (a.bytes, a.sha256));
        self.initialized = true;
        Ok(pb::InitComplete {
            error: String::new(),
            timings: vec![timing("init", started)],
            modules,
            module_files_hash,
            module_archive,
        })
    }

    fn parse_job_dir(&self) -> Result<(Vec<TemplateVariable>, TagAnalysis)> {
        let job_path = self.job_path()?;
        let mut entries: Vec<PathBuf> = std::fs::read_dir(job_path)?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.extension().is_some_and(|extension| extension == "tf"))
            .collect();
        entries.sort();
        let mut variables = Vec::new();
        let mut sources = Vec::new();
        for path in entries {
            let source = std::fs::read_to_string(path)?;
            variables.extend(params::parse_variables(&source)?);
            sources.push(source);
        }
        let tags = params::analyze_workspace_tags(sources.iter().map(String::as_str))?;
        Ok((variables, tags))
    }

    async fn parse_inner(
        &mut self,
        log: &LogSink,
        cancel: &CancelToken,
    ) -> Result<pb::ParseComplete> {
        self.require_init()?;
        if cancel.is_cancelled() {
            return Err(Error::Cancelled {
                cmd: "parse".into(),
            });
        }
        let (variables, tags) = self.parse_job_dir()?;
        let template_variables = variables.iter().map(plain_variable).collect();
        let readme = match std::fs::read(self.job_path()?.join("README.md")) {
            Ok(readme) => readme,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(Error::Io(error)),
        };
        send_log(
            log,
            "parse",
            pb::LogLevel::Debug,
            format!("parsed {} template variables", variables.len()),
        )
        .await?;
        Ok(pb::ParseComplete {
            error: String::new(),
            template_variables,
            readme,
            workspace_tags: tags.values.into_iter().collect(),
        })
    }

    fn context_from_plan(&self, req: &pb::PlanRequest) -> Result<JobContext> {
        let metadata = req.metadata.clone().unwrap_or_default();
        let previous = index_values(&req.previous_parameter_values, "previous parameter")?;
        let mut variables = BTreeMap::new();
        let mut sensitive_variables = BTreeSet::new();
        for value in &req.variable_values {
            if variables
                .insert(value.name.clone(), value.value.clone())
                .is_some()
            {
                return Err(Error::Validation(format!(
                    "duplicate variable value {:?}",
                    value.name
                )));
            }
            if value.sensitive {
                sensitive_variables.insert(value.name.clone());
            }
        }
        let mut parameters = Vec::new();
        let mut names = BTreeSet::new();
        for value in &req.rich_parameter_values {
            if !names.insert(value.name.clone()) {
                return Err(Error::Validation(format!(
                    "duplicate parameter value {:?}",
                    value.name
                )));
            }
            let previous = previous.get(&value.name);
            parameters.push(ParameterValue {
                name: value.name.clone(),
                value: value.value.clone(),
                previous: previous.map(|value| value.value.clone()),
                sensitive: value.sensitive || previous.is_some_and(|previous| previous.sensitive),
            });
        }
        let transition = match metadata.transition() {
            pb::WorkspaceTransition::Stop => Transition::Stop,
            pb::WorkspaceTransition::Delete => Transition::Destroy,
            pb::WorkspaceTransition::Start | pb::WorkspaceTransition::Unspecified => {
                Transition::Start
            }
        };
        Ok(JobContext {
            url: metadata.access_url,
            organization_id: metadata.organization_id,
            organization_name: metadata.organization_name,
            transition,
            workspace_name: metadata.workspace_name,
            workspace_id: metadata.workspace_id,
            workspace_build_id: metadata.build_id,
            owner: metadata.workspace_owner_username,
            owner_email: metadata.workspace_owner_email,
            owner_name: metadata.workspace_owner_full_name,
            owner_groups: metadata.workspace_owner_role_names,
            workspace_tags: metadata.workspace_tags.into_iter().collect(),
            template_id: nonempty(metadata.template_id).or_else(|| self.ctx.template_id.clone()),
            template_name: nonempty(metadata.template_name),
            template_version_id: nonempty(metadata.template_version_id)
                .or_else(|| self.ctx.template_version_id.clone()),
            variables,
            sensitive_variables,
            parameters,
            verbose: self.ctx.verbose,
            tf_cli_config_file: self.ctx.tf_cli_config_file.clone(),
            ..Default::default()
        })
    }

    async fn plan_inner(
        &mut self,
        req: pb::PlanRequest,
        log: &LogSink,
        cancel: &CancelToken,
    ) -> Result<pb::PlanComplete> {
        self.require_init()?;
        let ctx = self.context_from_plan(&req)?;
        let job_path = self.job_path()?;
        if !req.state.is_empty() {
            std::fs::write(job_path.join(STATE_FILENAME), &req.state)?;
        }
        self.ctx = ctx;
        self.applied = None;
        let plan_started = Instant::now();
        // Stop is an apply with start_count = 0, not a destroy. Templates use
        // that distinction to remove compute while retaining persistent data.
        let destroy = matches!(self.ctx.transition, Transition::Destroy);
        self.run(
            runner::argv_plan_for(&self.ctx.variables, destroy),
            "plan",
            vec![2],
            true,
            log,
            cancel,
        )
        .await?;
        let plan_timing = timing("plan", plan_started);
        let show_started = Instant::now();
        // JSON can contain provider-generated tokens absent from the redaction list.
        let show = self
            .run(
                runner::argv_show(PLAN_FILENAME),
                "show",
                Vec::new(),
                false,
                log,
                cancel,
            )
            .await?;
        let show_timing = timing("show", show_started);
        let plan: Plan = serde_json::from_str(show.stdout.trim())
            .map_err(|error| Error::TfJson(format!("plan json: {error}")))?;
        if !plan.format_supported() {
            return Err(Error::TfJson(format!(
                "unsupported plan format_version {:?}, expected >= {}",
                plan.format_version,
                crate::tfjson::PLAN_FORMAT_VERSION
            )));
        }
        let values = plan
            .planned_values
            .clone()
            .or_else(|| plan.prior_state.clone())
            .unwrap_or_default();
        let extracted = extract::convert(&values, None)?;
        // Reject invalid credit economics during plan, before apply can create
        // resources. The server repeats this check for external provisioners.
        let daily_cost = extract::validated_total_daily_cost(&extracted)?;
        let diffs = diff::summarize(&plan);
        let resource_replacements = diffs
            .iter()
            .filter(|diff| diff.action == ChangeAction::Replace)
            .map(|diff| pb::ResourceReplacement {
                resource: diff.address.clone(),
                action: if diff.replace_paths.is_empty() {
                    "replace".into()
                } else {
                    diff.replace_paths.join(",")
                },
            })
            .collect::<Vec<_>>();
        let rendered = diff::render(&plan, &self.ctx.secrets());
        if !rendered.is_empty() {
            send_log(log, "plan", pb::LogLevel::Info, rendered).await?;
        }
        for replacement in &resource_replacements {
            send_log(
                log,
                "plan",
                pb::LogLevel::Warn,
                format!(
                    "resource {} will be replaced ({})",
                    replacement.resource, replacement.action
                ),
            )
            .await?;
        }
        let raw_json = show.stdout.into_bytes();
        self.planned = Some(values);
        Ok(pb::PlanComplete {
            error: String::new(),
            timings: vec![plan_timing, show_timing],
            plan: raw_json,
            daily_cost,
            resource_replacements,
        })
    }

    fn store_applied(&mut self, raw_state: &[u8], shown_json: &str) -> Result<()> {
        let raw: State = serde_json::from_slice(raw_state)
            .map_err(|error| Error::TfJson(format!("raw state json: {error}")))?;
        if raw.version != 4 {
            return Err(Error::TfJson(format!(
                "unsupported state version {}, expected 4",
                raw.version
            )));
        }
        let shown: State = serde_json::from_str(shown_json)
            .map_err(|error| Error::TfJson(format!("state show json: {error}")))?;
        let values = shown.values.unwrap_or_default();
        extract::convert(&values, None)?;
        self.applied = Some(values);
        Ok(())
    }

    async fn apply_inner(
        &mut self,
        log: &LogSink,
        cancel: &CancelToken,
    ) -> Result<pb::ApplyComplete> {
        self.require_init()?;
        if self.planned.is_none() {
            return Err(Error::Config("plan must complete before apply".into()));
        }
        let started = Instant::now();
        let result: Result<Vec<u8>> = async {
            self.run(
                runner::argv_apply(PLAN_FILENAME),
                "apply",
                Vec::new(),
                true,
                log,
                cancel,
            )
            .await?;
            let raw_state = std::fs::read(self.job_path()?.join(STATE_FILENAME))?;
            // State JSON has the same provider-generated token exposure as plan JSON.
            let shown = self
                .run(
                    runner::argv_show_state(),
                    "show",
                    Vec::new(),
                    false,
                    log,
                    cancel,
                )
                .await?;
            self.store_applied(&raw_state, shown.stdout.trim())?;
            Ok(raw_state)
        }
        .await;
        match result {
            Ok(state) => Ok(pb::ApplyComplete {
                state,
                error: String::new(),
                timings: vec![timing("apply", started)],
            }),
            Err(error) => Ok(pb::ApplyComplete {
                state: std::fs::read(self.job_path()?.join(STATE_FILENAME)).unwrap_or_default(),
                error: error.to_string(),
                timings: vec![timing("apply", started)],
            }),
        }
    }

    async fn graph_inner(
        &mut self,
        req: pb::GraphRequest,
        log: &LogSink,
        cancel: &CancelToken,
    ) -> Result<pb::GraphComplete> {
        self.require_init()?;
        let started = Instant::now();
        let (values, args) = match req.source() {
            pb::GraphSource::Plan => {
                let planned = self
                    .planned
                    .as_ref()
                    .ok_or_else(|| Error::Config("plan must complete before graph".into()))?;
                // `plan -out` left the saved plan in the job directory; the
                // graph must read that artifact, not the bare configuration.
                (planned.clone(), runner::argv_graph_plan())
            }
            pb::GraphSource::State => {
                let applied = self.applied.as_ref().ok_or_else(|| {
                    Error::Config("apply must complete before state graph".into())
                })?;
                (applied.clone(), runner::argv_graph_state())
            }
            pb::GraphSource::Unspecified => {
                return Err(Error::Config("graph source must be plan or state".into()));
            }
        };
        let output = self
            .run(args, "graph", Vec::new(), true, log, cancel)
            .await?;
        let graph = crate::graph::DotGraph::parse(&output.stdout);
        let extracted = extract::convert(&values, Some(&graph))?;
        let evaluated_parameters = params::find_evaluated_parameters(&values);
        let parameters = evaluated_parameters
            .iter()
            .map(params::rich_parameter)
            .collect::<Result<Vec<_>>>()?;
        let sensitive_parameters = evaluated_parameters
            .iter()
            .filter(|parameter| {
                parameter
                    .get("sensitive")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            })
            .filter_map(|parameter| parameter.get("name").and_then(Value::as_str))
            .collect::<BTreeSet<_>>();
        let presets = extracted
            .presets
            .iter()
            .map(|preset| pb::Preset {
                name: preset.name.clone(),
                parameters: preset
                    .parameters
                    .iter()
                    .map(|(name, value)| pb::VariableValue {
                        name: name.clone(),
                        value: value.clone(),
                        sensitive: sensitive_parameters.contains(name.as_str()),
                    })
                    .collect(),
                description: preset.description.clone(),
                icon: preset.icon.clone(),
                default: preset.default,
                desired_instances: preset.prebuild.as_ref().map_or(0, |prebuild| {
                    i32::try_from(prebuild.instances).unwrap_or(i32::MAX)
                }),
                prebuild_expiration_policy: preset
                    .prebuild
                    .as_ref()
                    .map_or_else(String::new, |prebuild| prebuild.expiration_policy.clone()),
                prebuild_scheduling: preset
                    .prebuild
                    .as_ref()
                    .map_or_else(String::new, |prebuild| prebuild.scheduling.clone()),
            })
            .collect();
        Ok(pb::GraphComplete {
            error: String::new(),
            timings: vec![timing("graph", started)],
            resources: proto_resources(&extracted),
            parameters,
            presets,
            has_external_agents: extracted.has_external_agents,
        })
    }
}

#[async_trait]
impl ProvisionerSession for TerraformSession {
    // Resolves to the inherent `TerraformSession::job_dir` (inherent methods
    // take precedence over trait methods), exposing the concrete directory
    // through the trait object.
    fn job_dir(&self) -> Option<&std::path::Path> {
        self.job_dir()
    }

    async fn init(
        &mut self,
        req: pb::InitRequest,
        log: LogSink,
        cancel: CancelToken,
    ) -> ProvisionerResult<pb::InitComplete> {
        complete_result(self.init_inner(req, &log, &cancel).await, &cancel)
    }

    async fn parse(
        &mut self,
        _req: pb::ParseRequest,
        log: LogSink,
        cancel: CancelToken,
    ) -> ProvisionerResult<pb::ParseComplete> {
        complete_result(self.parse_inner(&log, &cancel).await, &cancel)
    }

    async fn plan(
        &mut self,
        req: pb::PlanRequest,
        log: LogSink,
        cancel: CancelToken,
    ) -> ProvisionerResult<pb::PlanComplete> {
        complete_result(self.plan_inner(req, &log, &cancel).await, &cancel)
    }

    async fn apply(
        &mut self,
        req: pb::ApplyRequest,
        log: LogSink,
        cancel: CancelToken,
    ) -> ProvisionerResult<pb::ApplyComplete> {
        let _ = req;
        complete_result(self.apply_inner(&log, &cancel).await, &cancel)
    }

    async fn graph(
        &mut self,
        req: pb::GraphRequest,
        log: LogSink,
        cancel: CancelToken,
    ) -> ProvisionerResult<pb::GraphComplete> {
        complete_result(self.graph_inner(req, &log, &cancel).await, &cancel)
    }
}

trait Complete: Sized {
    fn canceled() -> Self;
}

macro_rules! impl_complete {
    ($($type:ty),+ $(,)?) => {
        $(
            impl Complete for $type {
                fn canceled() -> Self {
                    Self {
                        error: "provisioner session canceled".into(),
                        ..Default::default()
                    }
                }
            }
        )+
    };
}

impl_complete!(
    pb::InitComplete,
    pb::ParseComplete,
    pb::PlanComplete,
    pb::ApplyComplete,
    pb::GraphComplete,
);

fn complete_result<T: Complete>(result: Result<T>, cancel: &CancelToken) -> ProvisionerResult<T> {
    match result {
        Ok(complete) => Ok(complete),
        Err(Error::Cancelled { .. }) if cancel.is_cancelled() => Ok(T::canceled()),
        Err(Error::Cancelled { .. }) => Err(ProvisionerError::Canceled),
        Err(Error::UpdateStreamClosed) => Err(ProvisionerError::UpdateStreamClosed),
        Err(Error::Io(error)) => Err(ProvisionerError::Other(error)),
        Err(error) => Err(ProvisionerError::job(error.to_string())),
    }
}

fn index_values(
    values: &[pb::VariableValue],
    kind: &str,
) -> Result<BTreeMap<String, pb::VariableValue>> {
    let mut indexed = BTreeMap::new();
    for value in values {
        if indexed.insert(value.name.clone(), value.clone()).is_some() {
            return Err(Error::Validation(format!(
                "duplicate {kind} value {:?}",
                value.name
            )));
        }
    }
    Ok(indexed)
}

fn plain_variable(variable: &TemplateVariable) -> pb::TemplateVariable {
    let variable_type = match variable.json_type.as_str() {
        "array" => "list(string)",
        "boolean" => "bool",
        other => other,
    };
    pb::TemplateVariable {
        name: variable.name.clone(),
        description: variable.description.clone().unwrap_or_default(),
        r#type: variable_type.into(),
        default_value: variable.default.as_ref().map_or_default(value_string),
        required: variable.required,
        sensitive: variable.sensitive,
        validations: Some(pb::Validation {
            required: variable.required,
            ..Default::default()
        }),
        options: Vec::new(),
        ephemeral: false,
        icon: String::new(),
    }
}

fn value_string(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        other => other.to_string(),
    }
}

fn proto_resources(extracted: &Extracted) -> Vec<pb::Resource> {
    let mut agent_resources = Vec::new();
    let mut resources: BTreeMap<String, pb::Resource> = BTreeMap::new();
    for resource in &extracted.resources {
        resources.insert(resource.address.clone(), proto_resource(resource));
    }
    for agent in &extracted.agents {
        let proto_agent = proto_agent(agent);
        if agent.resources.is_empty() {
            agent_resources.push(pb::Resource {
                id: agent.address.clone(),
                name: agent.name.clone(),
                r#type: if agent.external {
                    // Address-sniffing mirrors the regular-agent branch:
                    // `module.x.coder_external_agent.vm` and the top-level
                    // `coder_external_agent.vm` both preserve the coder type.
                    if agent.address.contains("coder_external_agent.") {
                        "coder_external_agent".into()
                    } else {
                        "libredev_external_agent".into()
                    }
                } else if agent.address.contains(".coder_agent.") {
                    "coder_agent".into()
                } else {
                    "libredev_agent".into()
                },
                agents: vec![proto_agent],
                instance_type: agent.instance_type.clone().unwrap_or_default(),
                arch: agent.arch.clone(),
                daily_cost: agent.daily_cost,
                metadata: Vec::new(),
                hide: false,
                icon: String::new(),
                module_path: String::new(),
            });
            continue;
        }
        for (index, resource) in agent.resources.iter().enumerate() {
            let entry = resources
                .entry(resource.address.clone())
                .or_insert_with(|| proto_resource(resource));
            entry.agents.push(proto_agent.clone());
            if index == 0 {
                entry.daily_cost += agent.daily_cost;
            }
        }
    }
    agent_resources.sort_by(|left, right| left.name.cmp(&right.name));
    agent_resources.extend(resources.into_values());
    agent_resources
}

fn proto_resource(resource: &Resource) -> pb::Resource {
    pb::Resource {
        id: resource.address.clone(),
        name: resource.name.clone(),
        r#type: resource.resource_type.clone(),
        agents: Vec::new(),
        instance_type: resource.instance_type.clone().unwrap_or_default(),
        arch: resource.arch.clone(),
        daily_cost: resource.daily_cost,
        metadata: proto_metadata(&resource.metadata),
        hide: resource.hide,
        icon: resource.icon.clone(),
        module_path: resource.module_path.clone(),
    }
}

fn proto_metadata(metadata: &[extract::MetadataItem]) -> Vec<pb::ResourceMetadata> {
    metadata
        .iter()
        .map(|item| pb::ResourceMetadata {
            key: item.key.clone(),
            value: item.value.clone(),
            sensitive: item.sensitive,
            is_null: item.is_null,
        })
        .collect()
}

fn proto_agent(agent: &Agent) -> pb::Agent {
    let mut scripts = Vec::new();
    if !agent.startup_script.is_empty() {
        scripts.push(legacy_script(
            "Startup Script",
            "/emojis/25b6-fe0f.png",
            "coder-startup-script.log",
            &agent.startup_script,
            &agent.startup_script_timeout,
            true,
            false,
            agent.startup_script_start_blocks_login,
        ));
    }
    if !agent.shutdown_script.is_empty() {
        scripts.push(legacy_script(
            "Shutdown Script",
            "/emojis/25c0.png",
            "coder-shutdown-script.log",
            &agent.shutdown_script,
            &agent.shutdown_timeout,
            false,
            true,
            false,
        ));
    }
    scripts.extend(agent.scripts.iter().map(proto_script));
    pb::Agent {
        id: agent.id.clone(),
        instance_id: agent.instance_id.clone().unwrap_or_default(),
        resource_id: agent.address.clone(),
        arch: agent.arch.clone(),
        operating_system: agent.operating_system.clone(),
        apps: agent
            .apps
            .iter()
            .map(|app| pb::App {
                id: app.id.clone(),
                display_name: app.display_name.clone(),
                slug: app.slug.clone(),
                icon: app.icon.clone(),
                url: app.url.clone(),
                command: app.command.clone(),
                external: app.external,
                subdomain: app.subdomain,
                share_level: app.share_level.clone(),
                healthcheck_url: app.healthcheck_url.clone(),
                healthcheck_interval_ms: app.healthcheck_interval_ms,
                healthcheck_threshold: app.healthcheck_threshold,
                healthcheck_headers: app
                    .healthcheck_headers
                    .iter()
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect(),
                group: app.group.clone(),
                order: app.order,
                open_in: app.open_in.clone(),
                hidden: app.hidden,
                tooltip: app.tooltip.clone(),
            })
            .collect(),
        scripts,
        display_apps: agent.display_apps.clone(),
        env: agent
            .direct_env
            .iter()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect(),
        metadata: agent
            .metadata_collectors
            .iter()
            .map(|item| pb::AgentMetadata {
                key: item.key.clone(),
                display_name: item.display_name.clone(),
                script: item.script.clone(),
                interval_seconds: item.interval_seconds,
                timeout_seconds: item.timeout_seconds,
                order: item.order,
                interval: item.interval_seconds,
                timeout: item.timeout_seconds,
            })
            .collect(),
        resource_metadata: proto_metadata(&agent.metadata),
        extra_envs: agent
            .extra_envs
            .iter()
            .map(|item| pb::Env {
                name: item.name.clone(),
                value: item.value.clone(),
                merge_strategy: item.merge_strategy.clone(),
            })
            .collect(),
        name: agent.name.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
fn legacy_script(
    display_name: &str,
    icon: &str,
    log_path: &str,
    body: &str,
    timeout: &str,
    run_on_start: bool,
    run_on_stop: bool,
    start_blocks_login: bool,
) -> pb::Script {
    pb::Script {
        id: String::new(),
        display_name: display_name.into(),
        icon: icon.into(),
        log_file_path: log_path.into(),
        run_as: String::new(),
        timeout_seconds: extract::duration_seconds(timeout),
        start_on_login: start_blocks_login,
        start_blocks_login,
        log_path: log_path.into(),
        script: body.into(),
        cron: String::new(),
        run_on_start,
        run_on_stop,
        resource_address: String::new(),
        dependencies: Vec::new(),
    }
}

fn proto_script(script: &Script) -> pb::Script {
    pb::Script {
        id: script.id.clone(),
        display_name: script.display_name.clone(),
        icon: script.icon.clone(),
        log_file_path: script.log_file_path.clone(),
        run_as: script.run_as.clone(),
        timeout_seconds: extract::duration_seconds(&script.timeout),
        start_on_login: script.start_blocks_login,
        start_blocks_login: script.start_blocks_login,
        log_path: script.log_file_path.clone(),
        script: script.script.clone(),
        cron: script.cron.clone(),
        run_on_start: script.run_on_start,
        run_on_stop: script.run_on_stop,
        resource_address: script.resource_address.clone(),
        dependencies: script
            .dependencies
            .iter()
            .map(|dependency| pb::ScriptDependency {
                prerequisite_resource_address: dependency.prerequisite_resource_address.clone(),
                requirement: match dependency.requirement {
                    extract::ScriptDependencyRequirement::Success => {
                        pb::ScriptDependencyRequirement::Success as i32
                    }
                    extract::ScriptDependencyRequirement::Completion => {
                        pb::ScriptDependencyRequirement::Completion as i32
                    }
                },
            })
            .collect(),
    }
}

fn timing(stage: &str, started: Instant) -> pb::Timing {
    let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    // Keep the monotonic duration as the source of truth, but also carry a
    // wall-clock range for the build timeline. Deriving the start from the
    // same duration avoids a second clock read and keeps legacy consumers
    // compatible while giving new consumers an honest absolute range.
    let ended_at = chrono::Utc::now();
    let started_at = chrono::Duration::try_milliseconds(duration_ms)
        .and_then(|duration| ended_at.checked_sub_signed(duration))
        .unwrap_or(ended_at);
    let timestamp = |value: chrono::DateTime<chrono::Utc>| prost_types::Timestamp {
        seconds: value.timestamp(),
        nanos: i32::try_from(value.timestamp_subsec_nanos()).unwrap_or(0),
    };
    pb::Timing {
        stage: stage.into(),
        action: String::new(),
        section: String::new(),
        duration_ms,
        start: Some(timestamp(started_at)),
        end: Some(timestamp(ended_at)),
        source: "terraform".into(),
        resource: String::new(),
    }
}

async fn send_log(log: &LogSink, stage: &str, level: pb::LogLevel, output: String) -> Result<()> {
    log.send(pb::Log {
        source: pb::LogSource::Provisioner as i32,
        level: level as i32,
        created_at_ms: chrono::Utc::now().timestamp_millis(),
        stage: stage.into(),
        output,
    })
    .await
    .map_err(|_| Error::UpdateStreamClosed)
}

fn nonempty(value: String) -> Option<String> {
    if value.is_empty() { None } else { Some(value) }
}

fn validate_backends(job_dir: &Path) -> Result<()> {
    for entry in std::fs::read_dir(job_dir)? {
        let path = entry?.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        let source = if name.ends_with(".tf.json") {
            Some((std::fs::read_to_string(&path)?, true))
        } else if path.extension().is_some_and(|extension| extension == "tf") {
            Some((std::fs::read_to_string(&path)?, false))
        } else {
            None
        };
        let Some((source, json)) = source else {
            continue;
        };
        if json {
            params::validate_local_backend_json(&source)?;
        } else {
            params::validate_local_backend(&source)?;
        }
    }
    Ok(())
}

#[derive(Debug, serde::Deserialize)]
struct ModuleManifest {
    #[serde(default, rename = "Modules")]
    modules: Vec<ModuleManifestEntry>,
}

#[derive(Debug, serde::Deserialize)]
struct ModuleManifestEntry {
    #[serde(default, rename = "Key")]
    key: String,
    #[serde(default, rename = "Source")]
    source: String,
    #[serde(default, rename = "Version")]
    version: String,
}

fn read_modules(job_dir: &Path) -> Result<Vec<pb::Module>> {
    let path = job_dir.join(".terraform/modules/modules.json");
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(Error::Io(error)),
    };
    let manifest: ModuleManifest = serde_json::from_slice(&raw)?;
    Ok(manifest
        .modules
        .into_iter()
        .map(|module| pb::Module {
            direct: module.key.is_empty(),
            key: module.key,
            source: module.source,
            version: module.version,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message as _;
    use serde_json::json;

    #[test]
    fn template_configuration_survives_proto_round_trip() {
        let agent_id = "11111111-2222-4333-8444-555555555555";
        let values: Values = serde_json::from_value(json!({
            "root_module": {
                "resources": [
                    {
                        "address": "coder_agent.main",
                        "mode": "managed",
                        "type": "coder_agent",
                        "name": "main",
                        "values": {
                            "id": agent_id,
                            "name": "main",
                            "os": "linux",
                            "arch": "amd64",
                            "env": {"DIRECT": "agent", "PATH": "/agent"},
                            "startup_script": "echo start",
                            "startup_script_timeout": "5s",
                            "startup_script_behavior": "blocking",
                            "shutdown_script": "echo stop",
                            "shutdown_script_timeout": "7s",
                            "metadata": [{
                                "key": "commit",
                                "display_name": "Commit",
                                "script": "git rev-parse HEAD",
                                "interval": 15,
                                "timeout": 3,
                                "order": 2
                            }]
                        }
                    },
                    {
                        "address": "docker_container.dev",
                        "mode": "managed",
                        "type": "docker_container",
                        "name": "dev",
                        "values": {"id": "container-1", "agent_id": agent_id, "image": "ubuntu"}
                    },
                    {
                        "address": "coder_script.clone",
                        "mode": "managed",
                        "type": "coder_script",
                        "name": "clone",
                        "values": {
                            "agent_id": agent_id,
                            "display_name": "Clone",
                            "script": "git clone https://example.test/repo",
                            "run_on_start": true,
                            "start_blocks_login": true,
                            "timeout": 30,
                            "log_path": "clone.log",
                            "icon": "/clone.svg"
                        }
                    },
                    {
                        "address": "coder_script.build",
                        "mode": "managed",
                        "type": "coder_script",
                        "name": "build",
                        "values": {
                            "agent_id": agent_id,
                            "display_name": "Build",
                            "script": "make all",
                            "run_on_start": true,
                            "timeout": "1m",
                            "log_path": "build.log"
                        }
                    },
                    {
                        "address": "data.coder_script_order.order",
                        "mode": "data",
                        "type": "coder_script_order",
                        "name": "order",
                        "values": {
                            "rule": [{
                                "run": ["coder_script.build"],
                                "after": ["coder_script.clone"],
                                "requires": "completion"
                            }]
                        }
                    },
                    {
                        "address": "coder_env.path",
                        "mode": "managed",
                        "type": "coder_env",
                        "name": "path",
                        "values": {
                            "agent_id": agent_id,
                            "name": "PATH",
                            "value": "/extra",
                            "merge_strategy": "prepend"
                        }
                    },
                    {
                        "address": "coder_env.direct",
                        "mode": "managed",
                        "type": "coder_env",
                        "name": "direct",
                        "values": {
                            "agent_id": agent_id,
                            "name": "DIRECT",
                            "value": "extra"
                        }
                    },
                    {
                        "address": "coder_metadata.compute",
                        "mode": "managed",
                        "type": "coder_metadata",
                        "name": "compute",
                        "values": {
                            "resource_id": "docker_container.dev",
                            "hide": true,
                            "icon": "/metadata.svg",
                            "item": [
                                {"key": "visible", "value": "yes", "sensitive": false},
                                {"key": "empty"},
                                {"key": "secret", "value": "hunter2", "sensitive": true},
                                {"key": "null", "value": null, "is_null": true}
                            ]
                        }
                    },
                    {
                        "address": "coder_metadata.agent",
                        "mode": "managed",
                        "type": "coder_metadata",
                        "name": "agent",
                        "values": {
                            "resource_id": "coder_agent.main",
                            "item": [{"key": "agent_note", "value": "present"}]
                        }
                    }
                ]
            }
        }))
        .expect("values fixture");
        let extracted = extract::convert(&values, None).expect("extract template values");
        let graph = pb::GraphComplete {
            resources: proto_resources(&extracted),
            ..Default::default()
        };
        let decoded = pb::GraphComplete::decode(graph.encode_to_vec().as_slice())
            .expect("protobuf round trip");
        let resource = decoded
            .resources
            .iter()
            .find(|resource| resource.id == "docker_container.dev")
            .expect("compute resource");
        assert!(resource.hide);
        assert_eq!(resource.icon, "/metadata.svg");
        assert_eq!(
            resource.metadata.len(),
            4,
            "null metadata is retained on the wire"
        );
        assert!(
            resource
                .metadata
                .iter()
                .any(|item| { item.key == "secret" && item.sensitive && item.value == "hunter2" })
        );
        assert!(
            resource
                .metadata
                .iter()
                .any(|item| { item.key == "empty" && !item.is_null && item.value.is_empty() })
        );

        let agent = &resource.agents[0];
        assert_eq!(agent.name, "main");
        assert_eq!(agent.env.get("DIRECT").map(String::as_str), Some("agent"));
        assert_eq!(agent.extra_envs.len(), 2);
        assert!(agent.extra_envs.iter().any(|env| {
            env.name == "PATH" && env.value == "/extra" && env.merge_strategy == "prepend"
        }));
        assert_eq!(agent.metadata.len(), 1);
        assert_eq!(agent.metadata[0].key, "commit");
        assert_eq!(agent.metadata[0].interval_seconds, 15);
        assert_eq!(agent.metadata[0].timeout_seconds, 3);
        assert!(
            agent
                .resource_metadata
                .iter()
                .any(|item| { item.key == "agent_note" && item.value == "present" })
        );

        let startup = agent
            .scripts
            .iter()
            .find(|script| script.display_name == "Startup Script")
            .expect("legacy startup script");
        assert_eq!(startup.script, "echo start");
        assert!(startup.run_on_start);
        assert!(startup.start_on_login);
        assert!(startup.start_blocks_login);
        assert_eq!(startup.log_path, "coder-startup-script.log");
        assert_eq!(startup.timeout_seconds, 5);
        assert!(startup.resource_address.is_empty());
        let shutdown = agent
            .scripts
            .iter()
            .find(|script| script.display_name == "Shutdown Script")
            .expect("legacy shutdown script");
        assert_eq!(shutdown.script, "echo stop");
        assert!(shutdown.run_on_stop);
        assert_eq!(shutdown.timeout_seconds, 7);

        let clone = agent
            .scripts
            .iter()
            .find(|script| script.resource_address == "coder_script.clone")
            .expect("clone script");
        assert_eq!(clone.script, "git clone https://example.test/repo");
        assert!(clone.run_on_start);
        assert!(clone.start_on_login);
        assert_eq!(clone.log_file_path, "clone.log");
        let build = agent
            .scripts
            .iter()
            .find(|script| script.resource_address == "coder_script.build")
            .expect("build script");
        assert_eq!(build.script, "make all");
        assert_eq!(build.timeout_seconds, 60);
        assert_eq!(build.dependencies.len(), 1);
        assert_eq!(
            build.dependencies[0].prerequisite_resource_address,
            "coder_script.clone"
        );
        assert_eq!(
            build.dependencies[0].requirement,
            pb::ScriptDependencyRequirement::Completion as i32
        );
    }

    /// An external agent has no compute resource to ride on, so the bridge
    /// must emit it as a standalone `pb::Resource` typed
    /// `libredev_external_agent` (or the `coder_*` spelling it came from),
    /// carrying its agent (and attached scripts) on `agents`.
    #[test]
    fn external_agents_emit_as_standalone_resources() {
        let metal_id = "22222222-3333-4333-8444-555555555555";
        let values: Values = serde_json::from_value(json!({
            "root_module": {
                "resources": [
                    {
                        "address": "libredev_external_agent.metal",
                        "mode": "managed",
                        "type": "libredev_external_agent",
                        "name": "metal",
                        "values": {
                            "id": metal_id,
                            "name": "metal",
                            "token": "ldv_ag_metal_secret",
                            "os": "linux",
                            "arch": "amd64",
                            "auth": "token"
                        }
                    },
                    {
                        "address": "coder_external_agent.vm",
                        "mode": "managed",
                        "type": "coder_external_agent",
                        "name": "vm",
                        "values": {
                            "id": "33333333-4444-4333-8444-555555555555",
                            "name": "vm",
                            "token": "",
                            "os": "windows",
                            "arch": "amd64",
                            "auth": "instance-id"
                        }
                    },
                    {
                        "address": "libredev_script.setup",
                        "mode": "managed",
                        "type": "libredev_script",
                        "name": "setup",
                        "values": {
                            "agent_id": metal_id,
                            "display_name": "Setup",
                            "script": "apt-get update",
                            "run_on_start": true
                        }
                    }
                ]
            }
        }))
        .expect("external agent values");
        let extracted = extract::convert(&values, None).expect("extract");
        let graph = pb::GraphComplete {
            resources: proto_resources(&extracted),
            has_external_agents: extracted.has_external_agents,
            ..Default::default()
        };
        assert!(graph.has_external_agents);
        let decoded = pb::GraphComplete::decode(graph.encode_to_vec().as_slice())
            .expect("protobuf round trip");

        let metal = decoded
            .resources
            .iter()
            .find(|resource| resource.id == "libredev_external_agent.metal")
            .expect("standalone external agent resource");
        assert_eq!(metal.r#type, "libredev_external_agent");
        assert_eq!(metal.name, "metal");
        assert_eq!(metal.agents.len(), 1);
        assert_eq!(metal.agents[0].name, "metal");
        assert_eq!(metal.agents[0].operating_system, "linux");
        assert_eq!(metal.agents[0].arch, "amd64");
        assert!(
            metal.agents[0]
                .scripts
                .iter()
                .any(|script| script.resource_address == "libredev_script.setup"),
            "attached scripts ride the standalone resource"
        );

        let vm = decoded
            .resources
            .iter()
            .find(|resource| resource.id == "coder_external_agent.vm")
            .expect("coder-spelled external agent");
        assert_eq!(
            vm.r#type, "coder_external_agent",
            "the coder_* spelling is preserved on the wire"
        );
        assert_eq!(vm.agents[0].operating_system, "windows");

        assert_eq!(
            decoded
                .resources
                .iter()
                .filter(|resource| resource.r#type.contains("external_agent"))
                .count(),
            2,
            "exactly the two external agents carry external types"
        );
    }
}
