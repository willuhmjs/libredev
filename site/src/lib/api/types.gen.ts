/** Wire DTOs for the libredev control plane API. */

export type JsonValue =
	string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

export interface Page<T> {
	items: T[];
	next_cursor: string | null;
}

export interface Organization {
	id: string;
	name: string;
	display_name: string;
	icon: string;
	description: string;
	is_default: boolean;
	created_at: string;
	updated_at: string;
}

export interface OrganizationRef {
	id: string;
	name: string;
	display_name: string;
}

export type UserStatus = 'active' | 'dormant' | 'suspended' | 'unknown';
export type LoginType = 'password' | 'oidc' | 'token' | 'oauth2_app' | 'unknown';

export interface SlimRole {
	name: string;
	display_name: string;
	organization_id: string | null;
}

export type UserRole = 'member' | 'owner' | 'unknown';

export interface UserView {
	id: string;
	email: string;
	username: string;
	role: UserRole;
	status: UserStatus;
	created_at: string;
}

export interface User {
	id: string;
	username: string;
	name: string;
	avatar_url: string;
	email: string;
	created_at: string;
	updated_at: string;
	last_seen_at: string | null;
	status: UserStatus;
	login_type: LoginType;
	is_service_account: boolean;
	organization_ids: string[];
	roles: SlimRole[];
}

export interface AuthMethods {
	password: boolean;
	oidc: boolean;
	mfa: boolean;
	device_flow: boolean;
}

export interface LoginRequest {
	email: string;
	password: string;
	otp?: string | null;
}

export interface LoginResponse {
	/** Absent while a second factor is pending; present after sign-in completes. */
	session_token?: string;
	/**
	 * Present when the deployment enforces a second factor (spec 10
	 * `--require-mfa`): the session cookie is *not* set, a 5-minute pending
	 * session rides the `__Host-libredev_mfa` cookie, and the client must
	 * finish at `/auth/mfa`.
	 */
	mfa_required?: boolean;
}

export interface BootstrapRequest {
	email: string;
	username: string;
	password: string;
	/**
	 * Required by the server whenever initial setup is enabled (decision C11):
	 * either the configured `initial_setup.setup_token` or the one-time token
	 * the server printed to stderr on a tokenless first boot.
	 */
	setup_token?: string;
}

export interface BootstrapResponse {
	user: UserView;
	session_token: string;
}

/**
 * `GET /buildinfo` response, hand-maintained to match
 * `crates/libredev-types/src/buildinfo.rs` `LocalBuildInfo` field for field
 * (spec 17 section 2.8). Compile-time build identity plus the runtime
 * reachability URL; no update check lives behind this payload (air-gap C03),
 * and the older branded `BuildInfo`/`GET /meta/build` shape is not served.
 */
export interface LocalBuildInfo {
	version: string;
	/** Git commit sha, when the binary was built from a stamped checkout. */
	commit: string | null;
	/** RFC 3339 build timestamp, when the release build stamped one. */
	build_time: string | null;
	/** Whether the checkout had uncommitted changes at build time. */
	dirty: boolean;
	target_os: string;
	target_arch: string;
	agent_api_version: string;
	provisioner_api_version: string;
	external_url: string;
}

export interface BrandingSettings {
	site_title?: string;
	logo_url?: string;
	docs_url?: string;
	service_banner?: { message: string; type?: string };
}

export interface Edge {
	id: string;
	name: string;
	display_name?: string;
	url: string;
	region?: string;
	status?: string;
}

export type HealthSeverity = 'ok' | 'warning' | 'error' | 'unknown';
export type HealthSection =
	'database' | 'provisioners' | 'websocket' | 'access_url' | 'wireguard' | 'unknown';

/**
 * Health warning/error codes delivered today (R5.2-SRV stable-code table,
 * `crates/libredev-server/src/health.rs` and `provisionerd_host/mod.rs`).
 * The wire field stays an open `string` (codes are an append-only contract);
 * this union documents the current inventory that the UI surfaces verbatim.
 */
export type HealthStableCode =
	'LDB01' | 'LDB02' | 'LMESH01' | 'LMESH02' | 'LPD01' | 'LPD02' | 'LPD03';

export type HealthMessage = {
	code: string;
	message: string;
};

/**
 * `error` is `#[serde(default)] Option<String>` server-side, so null or
 * absent both decode here. The flattened `detail` object (`schema.d.ts`) is
 * deliberately never rendered: support-ish surfaces must not echo arbitrary
 * server strings (spec 17 section 2.7 redaction posture).
 */
export type HealthSectionReport = {
	section: HealthSection;
	severity: HealthSeverity;
	error: string | null;
	warnings: HealthMessage[];
	dismissed: boolean;
} & Record<string, JsonValue>;

export interface HealthReport {
	time: string;
	severity: HealthSeverity;
	server_version: string;
	sections: HealthSectionReport[];
}

export interface AuthorizationCheck {
	action: string;
	resource: string;
}

export interface AuthorizationResult {
	allowed: boolean;
	reason?: string;
}

export interface UserRef {
	id: string;
	username: string;
	name: string;
	avatar_url: string;
}

export type AgentLifecycle =
	| 'created'
	| 'starting'
	| 'start_timeout'
	| 'start_error'
	| 'ready'
	| 'shutting_down'
	| 'shutdown_timeout'
	| 'shutdown_error'
	| 'off'
	| 'unknown';

export type AgentConnectionStatus =
	'connecting' | 'connected' | 'disconnected' | 'timeout' | 'unknown';
export type AgentSubsystem = 'envbox' | 'envbuilder' | 'exectrace' | 'unknown';
export type DisplayApp =
	| 'vscode'
	| 'vscode_insiders'
	| 'web_terminal'
	| 'port_forwarding_helper'
	| 'ssh_helper'
	| 'unknown';

export type AppHealth = 'disabled' | 'initializing' | 'healthy' | 'unhealthy' | 'unknown';
export type AppStatusState = 'working' | 'idle' | 'complete' | 'failure' | 'unknown';
export type AppSharingLevel = 'owner' | 'authenticated' | 'organization' | 'public' | 'unknown';
export type PortShareLevel = AppSharingLevel;
export type AppOpenIn = 'slim_window' | 'tab' | 'unknown';

export interface AppHealthcheck {
	url: string;
	interval_ms: number;
	threshold: number;
}

export interface AppStatus {
	id: string;
	created_at: string;
	workspace_id: string;
	agent_id: string;
	app_id: string;
	state: AppStatusState;
	message: string;
	uri: string;
}

export interface App {
	id: string;
	slug: string;
	url: string | null;
	external: boolean;
	display_name: string;
	command: string | null;
	icon: string;
	subdomain: boolean;
	subdomain_name: string | null;
	sharing_level: AppSharingLevel;
	healthcheck: AppHealthcheck | null;
	health: AppHealth;
	group: string | null;
	hidden: boolean;
	open_in: AppOpenIn;
	tooltip: string;
	statuses: AppStatus[];
}

export interface AgentHealth {
	healthy: boolean;
	reason: string;
}

export interface AgentMetadataEntry {
	collected_at: string | null;
	age_seconds: number;
	key: string;
	display_name: string;
	value: string;
	error: string;
}

export interface LogSource {
	id: string;
	workspace_agent_id: string;
	display_name: string;
	icon: string;
	created_at: string;
}

export type ScriptStatus =
	'ok' | 'exit_failure' | 'timed_out' | 'pipes_left_open' | 'skipped' | 'canceled' | 'unknown';
export type ScriptDependencyRequirement = 'success' | 'completion' | 'unknown';

export interface ScriptDependency {
	script_id: string;
	requirement: ScriptDependencyRequirement;
}

export interface Script {
	id: string;
	log_source_id: string;
	log_path: string;
	script: string;
	cron: string;
	run_on_start: boolean;
	run_on_stop: boolean;
	start_blocks_login: boolean;
	timeout_ms: number;
	display_name: string;
	resource_address: string;
	dependencies: ScriptDependency[];
	exit_code: number | null;
	status: ScriptStatus | null;
}

export interface WorkspaceAgent {
	id: string;
	parent_id: string | null;
	name: string;
	resource_id: string;
	instance_id: string;
	architecture: string;
	operating_system: string;
	directory: string;
	expanded_directory: string;
	version: string;
	connection_timeout_seconds: number;
	first_connected_at: string | null;
	last_connected_at: string | null;
	disconnected_at: string | null;
	started_at: string | null;
	ready_at: string | null;
	status: AgentConnectionStatus;
	lifecycle_state: AgentLifecycle;
	health: AgentHealth;
	environment_variables: Record<string, string>;
	apps: App[];
	log_sources: LogSource[];
	scripts: Script[];
	metadata: AgentMetadataEntry[];
	subsystems: AgentSubsystem[];
	display_apps: DisplayApp[];
	troubleshooting_url: string;
	logs_length: number;
	logs_overflowed: boolean;
	created_at: string;
	updated_at: string;
}

export type JobStatus =
	'pending' | 'running' | 'succeeded' | 'canceling' | 'canceled' | 'failed' | 'unknown';
export type JobKind =
	'workspace_build' | 'template_version_import' | 'template_version_dry_run' | 'unknown';

export interface JobInput {
	template_version_id: string | null;
	workspace_build_id: string | null;
	error: string | null;
}

export interface Job {
	id: string;
	organization_id: string;
	initiator_id: string;
	kind: JobKind;
	status: JobStatus;
	error: string | null;
	error_code: string | null;
	created_at: string;
	started_at: string | null;
	completed_at: string | null;
	canceled_at: string | null;
	file_id: string;
	tags: Record<string, string>;
	queue_position: number;
	queue_size: number;
	input: JobInput;
	available_worker_ids: string[];
	logs_overflowed: boolean;
}

export interface JobRef {
	id: string;
	status: JobStatus;
}

export interface MatchedProvisioners {
	count: number;
	available: number;
	most_recently_seen: string | null;
}

export type WorkspaceStatus =
	| 'pending'
	| 'starting'
	| 'running'
	| 'stopping'
	| 'stopped'
	| 'deleting'
	| 'deleted'
	| 'failed'
	| 'canceling'
	| 'canceled'
	| 'unknown';

export const ACTIVE_BUILD_STATUSES: WorkspaceStatus[] = [
	'pending',
	'starting',
	'stopping',
	'canceling',
	'deleting',
];

export type BuildTransition = 'start' | 'stop' | 'delete' | 'unknown';
export type BuildReason =
	| 'initiator'
	| 'autostart'
	| 'autostop'
	| 'dormancy'
	| 'failed_stop'
	| 'autodelete'
	| 'dashboard'
	| 'cli'
	| 'ssh_connection'
	| 'app_connection'
	| 'unknown';

export interface ResourceMetadata {
	key: string;
	value: string;
	sensitive: boolean;
}

export interface Resource {
	id: string;
	job_id: string;
	transition: BuildTransition;
	kind: string;
	name: string;
	hidden: boolean;
	icon: string;
	agents: WorkspaceAgent[];
	metadata: ResourceMetadata[];
	daily_cost_credits: number;
	created_at: string;
}

export interface Build {
	id: string;
	workspace_id: string;
	workspace_name: string;
	workspace_owner: UserRef;
	template_version_id: string;
	template_version_name: string;
	build_number: number;
	transition: BuildTransition;
	initiator: UserRef;
	job: Job;
	reason: BuildReason;
	resources: Resource[];
	deadline: string | null;
	max_deadline: string | null;
	status: WorkspaceStatus;
	daily_cost_credits: number;
	matched_provisioners: MatchedProvisioners | null;
	has_external_agent: boolean;
	preset_id: string | null;
	created_at: string;
	updated_at: string;
}

export type AutomaticUpdates = 'always' | 'never' | 'unknown';

export interface WorkspaceHealth {
	healthy: boolean;
	failing_agent_ids: string[];
}

export interface Workspace {
	id: string;
	created_at: string;
	updated_at: string;
	owner_id: string;
	owner_name: string;
	owner_avatar_url: string;
	organization_id: string;
	organization_name: string;
	template_id: string;
	template_name: string;
	template_display_name: string;
	template_icon: string;
	latest_build: Build;
	latest_app_status: AppStatus | null;
	outdated: boolean;
	name: string;
	autostart_schedule: string | null;
	next_start_at: string | null;
	ttl_ms: number | null;
	last_used_at: string;
	dormant_at: string | null;
	deleting_at: string | null;
	health: WorkspaceHealth;
	automatic_updates: AutomaticUpdates;
	allow_renames: boolean;
	favorite: boolean;
	shared_with: UserRef[];
}

export interface BuildParameter {
	name: string;
	value: string;
}

export interface CreateWorkspaceRequest {
	name: string;
	template_id: string;
	template_version_id?: string | null;
	preset_id?: string | null;
	parameters: BuildParameter[];
	autostart_schedule?: string | null;
	ttl_ms?: number | null;
}

export interface DayWindow {
	days_of_week: string[];
	weeks: number;
}

export type ProvisionerType = 'terraform' | 'unknown';
export type TemplateVersionWarning = 'UNSUPPORTED_WORKSPACES' | 'UNKNOWN';

export interface TemplateVersion {
	id: string;
	template_id: string | null;
	organization_id: string;
	name: string;
	message: string;
	job: Job;
	readme: string;
	created_by: UserRef;
	archived_at: string | null;
	warnings: TemplateVersionWarning[];
	matched_provisioners: MatchedProvisioners | null;
	created_at: string;
	updated_at: string;
}

export interface TemplateVersionParameter {
	name: string;
	schema: JsonValue;
}

export interface Template {
	id: string;
	organization_id: string;
	name: string;
	display_name: string;
	description: string;
	icon: string;
	provisioner: ProvisionerType;
	active_version_id: string;
	deprecated_at: string | null;
	deprecation_message: string;
	created_by: UserRef;
	created_at: string;
	updated_at: string;
	default_ttl_ms: number;
	activity_bump_ms: number;
	failure_ttl_ms: number;
	dormant_after_ms: number;
	auto_delete_after_ms: number;
	autostart_requirement: DayWindow | null;
	autostop_requirement: DayWindow | null;
	allow_user_autostart: boolean;
	allow_user_autostop: boolean;
	allow_user_cancel_jobs: boolean;
	require_active_version: boolean;
	allow_renames: boolean;
	max_port_share_level: PortShareLevel;
}

export interface TemplatePreset {
	id: string;
	template_version_id: string;
	name: string;
	description: string;
	icon: string;
	is_default: boolean;
	default_values: BuildParameter[];
	created_at: string;
	updated_at: string;
}

// --- Prebuild pools (decision F4; R4.1) -----------------------------------
// Pinned to the delivered DTOs in `crates/libredev-types/src/templates.rs`
// and the routes mounted by `crates/libredev-server/src/prebuilds/handlers.rs`
// (paths relative to /api/v1):
//
//   GET    /templates/{template_id}/prebuild-pools          (PrebuildPool[])
//   PUT    /templates/{template_id}/prebuild-pools          (200, PrebuildPool; upsert per preset)
//   GET    /templates/{template_id}/prebuild-pools/status   (PrebuildPoolStatus[])
//   DELETE /templates/{template_id}/prebuild-pools/{pool_id}(204)
//   POST   /workspaces/claim-prebuild                       (WorkspaceView; 200 warm AND cold)

/** Prebuild pool config for one preset (`templates.rs PrebuildPool`). */
export interface PrebuildPool {
	id: string;
	template_id: string;
	preset_id: string;
	min_ready: number;
	max_ready: number;
	/** Empty string stores as absent; a five-field cron bounds the window. */
	schedule_cron?: string | null;
	/** IANA zone the schedule is evaluated in (UTC today; shape-checked). */
	schedule_timezone?: string | null;
	created_at: string;
	updated_at: string;
}

/** `PUT /templates/{template_id}/prebuild-pools` body (`templates.rs UpsertPrebuildPool`). */
export interface UpsertPrebuildPool {
	preset_id: string;
	min_ready: number;
	max_ready: number;
	schedule_cron?: string | null;
	schedule_timezone?: string | null;
}

/** Reconciler health view of one pool (`templates.rs PrebuildPoolStatus`). */
export interface PrebuildPoolStatus {
	pool_id: string;
	preset_id: string;
	preset_name: string;
	/** `healthy | backoff | hard_limited | validation_failed` (server CHECK). */
	status: string;
	failure_count: number;
	last_failure_at?: string | null;
	/** Constant the server enforces before freezing the pool. */
	hard_failure_limit: number;
	desired_instances: number;
	in_window: boolean;
	ready_count: number;
	building_count: number;
	claimed_count: number;
	last_success_at?: string | null;
}

/** `POST /workspaces/claim-prebuild` body (`workspaces.rs ClaimPrebuildRequest`). */
export interface ClaimPrebuildRequest {
	template_id: string;
	preset_id?: string | null;
	/** Accepted but not used for selection; pools are matched by (template, preset, parameters). */
	pool_id?: string | null;
	name: string;
	parameters: BuildParameter[];
}

/**
 * Group origin. The delivered column is a Postgres enum (`users/model.rs`
 * `GroupResponse.source`) with `user` and `oidc` in use today; keep the
 * string union closed only for values the UI branches on.
 */
export type GroupSource = 'user' | 'oidc' | (string & {});

/**
 * Wire shape of the delivered group routes (`users/model.rs GroupResponse`,
 * served by `GET /organizations/{org}/groups`, `GET /groups`, and
 * `GET /groups/{group}` as `{ groups: Group[] }` / one `Group`). There is no
 * embedded member list and no member array; the live member count is
 * `members_count` and the budget is uptime milliseconds.
 */
export interface Group {
	id: string;
	organization_id: string;
	name: string;
	display_name: string;
	avatar_url: string;
	source: GroupSource;
	members_count: number;
	/** Group quota allowance in uptime milliseconds (C04 unit contract). */
	quota_allowance_ms: number;
	created_at: string;
	updated_at: string;
}

/**
 * Quota policy row (`libredev-types quotas.rs QuotaPolicy`): one budget per
 * owner and organization, every value in uptime milliseconds (C04). The row
 * has no client-visible id; it is addressed by `(owner_id, organization_id)`.
 */
export interface QuotaPolicy {
	owner_id: string;
	organization_id: string;
	allowance_ms: number;
	consumed_ms: number;
	fence_version: number;
	updated_at: string;
}

/** `PUT /organizations/{organization}/quotas` body (upsert one owner's budget). */
export interface UpdateQuotaPolicy {
	owner_id: string;
	allowance_ms: number;
}

/** `GET /users/{user}/workspace-quota` item: per-workspace uptime ledger row. */
export interface WorkspaceQuota {
	workspace_id: string;
	allowance_ms: number;
	consumed_ms: number;
}

export type AuditAction =
	| 'create'
	| 'write'
	| 'delete'
	| 'start'
	| 'stop'
	| 'login'
	| 'logout'
	| 'register'
	| 'request_password_reset'
	| 'unknown';

export interface AuditDiffField {
	old: JsonValue | null;
	new: JsonValue | null;
	secret: boolean;
}

export interface AuditLog {
	id: string;
	request_id: string;
	time: string;
	ip: string;
	user_agent: string;
	resource_type: string;
	resource_id: string;
	resource_target: string;
	resource_icon: string;
	action: AuditAction;
	diff: Record<string, AuditDiffField>;
	status_code: number;
	additional_fields: JsonValue;
	description: string;
	resource_link: string;
	is_deleted: boolean;
	organization: OrganizationRef | null;
	user: UserRef | null;
}

export type TokenKind = 'session' | 'pat' | 'provisioner' | 'oauth_app' | 'unknown';

/** Wire shape of `GET /users/me/tokens` and `GET /tokens/{id}` items. */
export interface Token {
	id: string;
	user_id: string;
	name: string;
	kind: TokenKind;
	scopes: string[];
	created_at: string;
	expires_at: string;
	last_used_at: string | null;
	revoked_at: string | null;
}

export interface CreateTokenRequest {
	name?: string;
	lifetime_ms?: number;
	scopes?: string[];
}

/** `POST /users/me/tokens` response: the full secret, shown exactly once. */
export interface CreatedToken {
	token: string;
}

export interface UserAppearance {
	theme_option?: 'system' | 'light' | 'dark';
	code_theme?: string;
	ui_theme?: string;
}

export type ProvisionerStatus = 'offline' | 'idle' | 'busy' | 'unknown';

export interface ProvisionerKey {
	id: string;
	organization_id: string;
	name: string;
	tags: Record<string, string>;
	created_at: string;
}

export interface Provisioner {
	id: string;
	organization_id: string;
	name: string;
	key_id: string;
	version: string;
	api_version: string;
	kinds: ProvisionerType[];
	tags: Record<string, string>;
	status: ProvisionerStatus | null;
	last_seen_at: string | null;
	current_job: JobRef | null;
	previous_job: JobRef | null;
	created_at: string;
}

export interface Notification {
	id: string;
	title: string;
	content?: string;
	created_at: string;
	read: boolean;
	severity?: string;
}

export interface InsightsSummary {
	period_start?: string;
	period_end?: string;
	active_user_count?: number;
	workspace_count?: number;
}

// --- Passkeys, TOTP, and recovery codes (spec 10, "WebAuthn / passkeys and
// MFA"). Shapes are pinned to the delivered server module
// (`crates/libredev-server/src/mfa`), which is not wired into the router yet.

export type MfaRequiredFactor = 'oidc' | 'passkey' | 'totp' | 'unknown' | null;

/** Wire shape of `GET /auth/mfa/status` (readable with a pending session). */
export interface MfaStatus {
	totp_enabled: boolean;
	totp_staged: boolean;
	passkeys: number;
	recovery_codes_remaining: number;
	require_mfa: MfaRequiredFactor;
	passkey_only_when_enrolled: boolean;
}

/** `POST /auth/mfa/enroll`: the `otpauth://` material for the authenticator app. */
export interface TotpEnrollment {
	otpauth_url: string;
	secret: string;
}

/**
 * `POST /auth/mfa/verify`. A pending session gains its real `session_token`;
 * confirming a staged enrollment returns the freshly minted single-use
 * recovery codes. Either field can be absent, never both on success.
 */
export interface MfaVerifyResponse {
	session_token?: string;
	recovery_codes?: string[];
}

/** One registered discoverable credential (`GET /auth/webauthn/passkeys`). */
export interface Passkey {
	id: string;
	nickname: string;
	transports: string[];
	discoverable: boolean;
	created_at: string;
	last_used_at: string | null;
}

/**
 * `POST /auth/{passkey,webauthn/passkeys,mfa/passkey}/begin`: the WebAuthn
 * `PublicKeyCredentialRequestOptions`/`...CreationOptions` JSON with its
 * single-use ceremony id.
 */
export interface WebauthnCeremony {
	challenge: JsonValue;
	ceremony_id: string;
}

/** Body of `POST /auth/passkey/finish` and `POST /auth/mfa/passkey/finish`. */
export interface PasskeyAssertionRequest {
	ceremony_id: string;
	credential: JsonValue;
}

/** Body of `POST /auth/webauthn/passkeys/finish`. */
export interface PasskeyRegistrationFinishRequest {
	ceremony_id: string;
	credential: JsonValue;
	nickname: string;
	transports?: string[];
}

/** Body shared by the session-minting ceremony finishes. */
export interface SessionTokenResponse {
	session_token: string;
}

// --- Realtime streams (spec 21 sections 2.1-2.5; lane R5.3-SITE) ----------
// DTOs for the SSE/WS surfaces spec 21 section 2.2 lists as the v1 streams.
// Shapes are reconciled against the R5.3-A server lane's in-flight working
// tree (server types in crates/libredev-types/src/workspaces.rs and the
// stream pumps in crates/libredev-server/src/realtime/, uncommitted when
// reviewed; re-check at merge). Remaining `CONTRACT-UNSTABLE` markers name
// what still has no server implementation. Wake semantics are the stable
// contract (spec 21 section 2.1 rule 1: "Wakes carry no data; watchers
// refetch"), so clients treat every payload field as an optional hint,
// never as state, and refetch on frames, gaps, and resync alike.

/**
 * `GET /workspaces/{id}/events` (and the `events-ws` twin) payload: the
 * server's `WorkspaceEvent` (crates/libredev-types/src/workspaces.rs, in
 * flight). The SSE `id:` / WS frame `id` cursor is `build_id` (UUIDv7,
 * time-sortable); resume replays from the cursor build inclusive and
 * clients reconcile by id (replace-by-id), so at-least-once delivery never
 * skips a build. Known emission gap (R5.3-SITE report): status-only
 * transitions that do not move the newest build row currently emit no
 * event, and no production code publishes workspace wakes yet, so quiet
 * streams advance on the server's 30 s backup poll; wake-only refetch keeps
 * the page correct either way.
 */
export interface WorkspaceEvent {
	workspace_id: string;
	build_id: string;
	build_number: number;
	transition: BuildTransition;
	reason: BuildReason;
	status: WorkspaceStatus;
	job_id: string;
	job_status: JobStatus;
	created_at: string;
	updated_at: string;
}

/**
 * Terminal `event: resync` close (spec 21 section 2.2 for non-cursor-able
 * gaps, section 2.5 for drain closes): the client must refetch and
 * re-establish from scratch. Server reasons (in-flight
 * crates/libredev-server/src/realtime/sse.rs `resync_reason`):
 * `stream-overflow`, `connection-drain`, `listener-reset`; `retry_after` is
 * the same seconds hint the 503 refusals carry. Behaviour is identical for
 * every reason, so `reason` stays advisory.
 */
export interface ResyncHint {
	reason?: string;
	retry_after?: string;
}

/**
 * Signal-only payload of `GET /agents/{id}/metadata` (spec 21 section 2.1
 * topic table: "none (signal)"; the wire topic is the batched
 * `agent_metadata:batch`, so the client refetches and never reads data from
 * the frame). CONTRACT-UNSTABLE: this route has no server implementation
 * yet; spec 21 section 2.1 is the source.
 */
export type AgentMetadataWake = Record<string, never>;

/**
 * `GET /notifications/stream` payload: the delivered inbox row (the in-
 * flight server's `NotificationStreamEvent`,
 * crates/libredev-server/src/realtime/stream.rs). The SSE `id:` cursor is
 * the notification id (UUIDv7), making resume exact (spec 21 section 2.2):
 * a first connect without a cursor baselines at the newest existing row, so
 * only new deliveries stream.
 */
export interface NotificationStreamEvent {
	id: string;
	/** Notification kind (stored as `template_name`, spec 14). */
	template_name: string;
	title: string;
	content: string;
	read_at: string | null;
	archived_at: string | null;
	created_at: string;
}

/**
 * Replica inventory item (spec 01 section 4.1 `nodes` table, spec 21
 * section 2.6). CONTRACT-UNSTABLE: neither `/replicas` nor `/meta/replicas`
 * is mounted by the server today, so `getReplicas()` has no live backing
 * until the HA lane lands; keep callers feature-detecting. Heartbeats land
 * every 5 s and a row older than 15 s reads dead.
 */
export interface Replica {
	/** Replica uuid stamped at boot (spec 21 section 2.6). */
	id: string;
	/** Open health string for this node. CONTRACT-UNSTABLE. */
	health: string;
	/** Latest `nodes` heartbeat; null for a node that never checked in. */
	last_heartbeat_at: string | null;
}
