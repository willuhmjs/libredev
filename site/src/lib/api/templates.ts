/**
 * Template and starter-example API. Field-for-field against the delivered
 * server module `crates/libredev-server/src/templates/{handlers.rs,store.rs,
 * examples.rs}`, which the boot assembly mounts at:
 *
 *   GET  /templates                          ({ items: TemplateRecord[], total })
 *   POST /templates                          (TemplateRecord)
 *   GET  /templates/{templateId}             (TemplateRecord)
 *   GET  /templates/{templateId}/versions    ({ items: VersionRecord[], total })
 *   POST /templates/{templateId}/versions    (VersionRecord; enqueues import)
 *   PUT  /templates/{templateId}/versions/active (TemplateRecord)
 *   PATCH /templates/{templateId}                (TemplateRecord; metadata; update RBAC)
 *   DELETE /templates/{templateId}               (204; ?force=true to ignore live workspaces)
 *   PATCH /templates/{templateId}/versions/{versionId} (VersionRecord; { archived } archive/unarchive)
 *   POST /templates/{templateId}/versions/cleanup   ({ archived_version_ids } bulk archive)
 *   GET  /templates/{templateId}/versions/{versionId} (VersionRecord; nested listing-tree alias)
 *   GET  /templates/{templateId}/versions/{versionId}/variables (classic variables; manage only)
 *   GET  /templates/{templateId}/versions/{versionId}/parameters (rich parameter schemas; template visibility)
 *   GET  /templates/{templateId}/versions/{versionId}/resources (Resource[]; nested declaration read)
 *   GET  /templates/{templateId}/presets           (active version's TemplatePreset[]; prebuilds lane)
 *   GET  /templates/{templateId}/versions/{versionId}/source    (source files; manage only)
 *   GET  /versions/{versionId}                   (VersionRecord; canonical flat read, spec 02)
 *   GET  /versions/{versionId}/resources         (Resource[]; declared import graph; template read)
 *   POST /versions/{versionId}/dry-run           (TemplateDryRunJob; optional provisioner_tags)
 *   GET  /versions/{versionId}/dry-run/{jobId}/matched-provisioners (aggregate daemon counts)
 *   POST /files                              (multipart; { id, hash })
 *   GET  /templates/examples                 ({ examples: ExampleTemplate[], total })
 *   GET  /templates/examples/{exampleId}     (ExampleTemplate)
 *
 * Wire notes: these list bodies are `{ items, total }` envelopes without a
 * cursor (the server returns every visible row); versions embed the import
 * job's status as a plain `job_status` string, not an embedded Job. Template
 * path segments accept only UUIDs (a non-UUID segment is a spec-17 404);
 * name lookup rides the list, matching the query factories.
 */

import { API_BASE, api, apiMultipart } from './client';
import type { AppSharingLevel, Resource, TemplateVersionParameter } from './types.gen';
import {
	streamLogsFromUrl,
	type BuildLogStreamHandle,
	type BuildLogStreamHandlers,
	type JobLog,
	type LogStreamOptions,
} from './builds';

/** Template row (`templates/store.rs TemplateRecord`). */
export interface TemplateRecord {
	id: string;
	organization_id: string;
	name: string;
	display_name: string;
	description: string;
	icon: string;
	/** Provisioner kind; `echo` and `terraform` ship in v1. */
	provisioner: string;
	/** Null until a version is activated. */
	active_version_id: string | null;
	/** Creating user id; the UserRef display join is deferred. */
	created_by: string;
	deprecated_reason: string;
	/** Renames are refused on the lifecycle PATCH while this is false. */
	allow_renames: boolean;
	/** Maximum delegated port-sharing level; older rows may omit it. */
	max_port_share_level?: AppSharingLevel;
	/**
	 * Failed-build cleanup grace in milliseconds (0 = never clean up failed
	 * builds). Optional for rollout tolerance: absence means the deployment
	 * predates the column, never "disabled" (which is an explicit 0).
	 */
	failure_ttl_ms?: number;
	/** Inactivity window before dormancy in ms (0 = never dormant). */
	dormant_after_ms?: number;
	/** Delay after dormancy before auto-deletion in ms (0 = never). */
	auto_delete_when_dormant_ms?: number;
	/** Usage-ping deadline bump window in ms (0 = bump disabled). */
	activity_bump_ms?: number;
	/** Whether workspace users may cancel running jobs (default true). */
	allow_user_cancel_jobs?: boolean;
	/**
	 * Whether this template's workspaces refuse non-browser connections
	 * (raw SSH tunnel, TCP port forward, terminal tickets minted with a
	 * non-session credential, desktop SSH transports). Optional for rollout
	 * tolerance: absence means the deployment predates the column, which
	 * allowed every connection path — never treat it as a restriction.
	 * Browser dashboard traffic is unaffected; the deployment-wide
	 * `browser_only` setting stacks on top regardless.
	 */
	browser_only?: boolean;
	created_at: string;
	updated_at: string;
}

/** Template version joined with its import job status (`store.rs VersionRecord`). */
export interface TemplateVersionRecord {
	id: string;
	/** Null for orphaned rows on the wire per store shape; UI treats as absent. */
	template_id: string;
	organization_id: string;
	name: string;
	message: string;
	readme: string;
	source_file_id: string | null;
	import_job_id: string;
	archived: boolean;
	/**
	 * `provisioner_jobs.status` as text: pending, running, canceling,
	 * succeeded, canceled, failed, or unknown. A version is only activatable
	 * (and buildable) once this reads succeeded.
	 */
	job_status: string;
	/** Live (non-prebuild) workspaces whose newest build pins this version. */
	workspace_count: number;
	created_at: string;
	updated_at: string;
}

export interface TemplateListBody {
	items: TemplateRecord[];
	total: number;
}

export interface TemplateVersionListBody {
	items: TemplateVersionRecord[];
	total: number;
}

/**
 * Classic Terraform input variable from a version's import-job schema.
 * This is not a rich parameter (`template_version_parameters`) or an
 * effective workspace build parameter. Sensitive values are always redacted.
 */
export interface TemplateClassicVariable {
	name: string;
	description: string;
	type: string;
	value: string;
	default_value: string;
	required: boolean;
	sensitive: boolean;
	/** True when an effective value exists, including a redacted sensitive one. */
	has_value: boolean;
}

export interface TemplateSourceFile {
	path: string;
	content: string;
}

export interface TemplateSource {
	version_id: string;
	source_file_id: string;
	files: TemplateSourceFile[];
}

/** Embedded starter (`templates/examples.rs ExampleTemplate`). */
export interface TemplateExample {
	id: string;
	name: string;
	description: string;
	icon: string;
	tags: string[];
	/** Repository path the starter was embedded from. */
	path: string;
	/** Root README.md, rendered as the template description. */
	markdown: string;
}

export interface ExampleListBody {
	examples: TemplateExample[];
	total: number;
}

/** `GET /templates`; `organization` narrows by organization name or id. */
export function listTemplates(organization?: string): Promise<TemplateListBody> {
	const qs = organization ? `?organization=${encodeURIComponent(organization)}` : '';
	return api<TemplateListBody>(`/templates${qs}`);
}

/** `GET /templates/{id}`; existence is hidden outside the caller's org. */
export function getTemplate(templateId: string): Promise<TemplateRecord> {
	return api<TemplateRecord>(`/templates/${encodeURIComponent(templateId)}`);
}

/** `GET /templates/{id}/versions`: every version, no cursor. */
export function listTemplateVersions(templateId: string): Promise<TemplateVersionListBody> {
	return api<TemplateVersionListBody>(`/templates/${encodeURIComponent(templateId)}/versions`);
}

/**
 * `GET /templates/{templateId}/versions/{versionId}/parameters`: the version's
 * rich parameter schema documents (`TemplateVersionParameter[]` = `{ name,
 * schema }`, JSON Schema + `x-libredev`), ordered by display_order then name.
 * Creation forms prompt from this surface; unlike the classic-variables read
 * it is gated on template visibility alone, and `default` is stripped from
 * sensitive parameters server-side.
 */
export function listTemplateVersionParameters(
	templateId: string,
	versionId: string
): Promise<TemplateVersionParameter[]> {
	return api<TemplateVersionParameter[]>(
		`/templates/${encodeURIComponent(templateId)}/versions/${encodeURIComponent(versionId)}/parameters`
	);
}

/** `GET /versions/{versionId}`: the canonical flat version read (spec 02
 * route map). The nested `GET /templates/{templateId}/versions/{versionId}`
 * stays the listing-tree form; both return the same body and a version is
 * visible exactly when its template is, so the flat path needs no template
 * id. */
export function getTemplateVersion(versionId: string): Promise<TemplateVersionRecord> {
	return api<TemplateVersionRecord>(`/versions/${encodeURIComponent(versionId)}`);
}

/**
 * `GET /versions/{versionId}/resources`: the import job's declared start/stop
 * resources with agents, apps, scripts, and masked metadata. Template `read`
 * RBAC is required; this is not a workspace's live build resource list.
 */
export function getTemplateVersionResources(versionId: string): Promise<Resource[]> {
	return api<Resource[]>(`/versions/${encodeURIComponent(versionId)}/resources`);
}

/** SSE import-log URL; a positive cursor resumes strictly after that log id. */
export function templateVersionLogsUrl(versionId: string, after = 0): string {
	const cursor = after > 0 ? `?after=${Math.floor(after)}` : '';
	return `${API_BASE}/versions/${encodeURIComponent(versionId)}/logs${cursor}`;
}

export function getTemplateVersionLogs(versionId: string, after = 0): Promise<JobLog[]> {
	return api<JobLog[]>(
		`/versions/${encodeURIComponent(versionId)}/logs?follow=false&after=${Math.floor(after)}`
	);
}

export function streamTemplateVersionLogs(
	versionId: string,
	handlers: BuildLogStreamHandlers,
	options: LogStreamOptions = {}
): BuildLogStreamHandle {
	return streamLogsFromUrl((after) => templateVersionLogsUrl(versionId, after), handlers, options);
}

/** Cancel an in-flight import; requires template update/cancel RBAC. */
export function cancelTemplateVersion(versionId: string): Promise<void> {
	return api<void>(`/versions/${encodeURIComponent(versionId)}/cancel`, { method: 'POST' });
}

export interface TemplateDryRunJob {
	id: string;
	template_version_id: string;
	initiator_id: string;
	status: string;
	/**
	 * Server-pinned claim tags of the queued job: either the explicit body
	 * map or the inherited import tags, always with the reserved
	 * `scope`/`owner` pair re-pinned to the submitter. Absent only on
	 * payloads written before the tag intake shipped.
	 */
	tags?: Record<string, string>;
	error?: string;
	error_code?: string;
	created_at: string;
	started_at: string | null;
	completed_at: string | null;
	canceled_at: string | null;
}

export interface CreateTemplateDryRunInput {
	workspace_name: string;
	rich_parameter_values?: { name: string; value: string }[];
	variable_values?: Record<string, string>;
	/**
	 * Provisioner routing tags. Leave the key out to inherit the version's
	 * import-job tags (the historical behavior); provide a map — `{}`
	 * included — to override inheritance exactly. The server re-pins the
	 * reserved `scope`/`owner` pair to the authenticated submitter and
	 * refuses a submitted foreign `owner` with a `provisioner_tags.owner`
	 * field validation (400) before the job exists.
	 */
	provisioner_tags?: Record<string, string>;
}

/** Start the provisionerd plan/graph-only dry-run path (201). */
export function createTemplateDryRun(
	versionId: string,
	input: CreateTemplateDryRunInput
): Promise<TemplateDryRunJob> {
	return api<TemplateDryRunJob>(`/versions/${encodeURIComponent(versionId)}/dry-run`, {
		method: 'POST',
		body: input,
	});
}

export function getTemplateDryRun(versionId: string, jobId: string): Promise<TemplateDryRunJob> {
	return api<TemplateDryRunJob>(
		`/versions/${encodeURIComponent(versionId)}/dry-run/${encodeURIComponent(jobId)}`
	);
}

/** Aggregate matched-daemon counts for one dry run; never names daemons. */
export interface DryRunMatchedProvisioners {
	count: number;
	available: number;
	most_recently_seen: string | null;
}

/**
 * `GET /versions/{versionId}/dry-run/{jobId}/matched-provisioners`: aggregate
 * diagnostics for the job's persisted tags — how many registered daemons
 * could claim it and how many are fresh. Counting uses the same tag
 * containment as the daemon claim path, so it answers "who will pick this
 * up" against the server-pinned tags, not the submitted map.
 */
export function getTemplateDryRunMatchedProvisioners(
	versionId: string,
	jobId: string
): Promise<DryRunMatchedProvisioners> {
	return api<DryRunMatchedProvisioners>(
		`/versions/${encodeURIComponent(versionId)}/dry-run/${encodeURIComponent(jobId)}/matched-provisioners`
	);
}

export function cancelTemplateDryRun(versionId: string, jobId: string): Promise<TemplateDryRunJob> {
	return api<TemplateDryRunJob>(
		`/versions/${encodeURIComponent(versionId)}/dry-run/${encodeURIComponent(jobId)}/cancel`,
		{ method: 'POST' }
	);
}

export function templateDryRunLogsUrl(versionId: string, jobId: string, after = 0): string {
	const cursor = after > 0 ? `?after=${Math.floor(after)}` : '';
	return `${API_BASE}/versions/${encodeURIComponent(versionId)}/dry-run/${encodeURIComponent(jobId)}/logs${cursor}`;
}

export function streamTemplateDryRunLogs(
	versionId: string,
	jobId: string,
	handlers: BuildLogStreamHandlers,
	options: LogStreamOptions = {}
): BuildLogStreamHandle {
	return streamLogsFromUrl(
		(after) => templateDryRunLogsUrl(versionId, jobId, after),
		handlers,
		options
	);
}

/** `GET /templates/{templateId}/versions/{versionId}/variables` (manage only). */
export function getTemplateVersionVariables(
	templateId: string,
	versionId: string
): Promise<TemplateClassicVariable[]> {
	return api<TemplateClassicVariable[]>(
		`/templates/${encodeURIComponent(templateId)}/versions/${encodeURIComponent(versionId)}/variables`
	);
}

/** `GET /templates/{templateId}/versions/{versionId}/source` (manage only). */
export function getTemplateVersionSource(
	templateId: string,
	versionId: string
): Promise<TemplateSource> {
	return api<TemplateSource>(
		`/templates/${encodeURIComponent(templateId)}/versions/${encodeURIComponent(versionId)}/source`
	);
}

/** `GET /templates/examples`: the embedded starter inventory. */
export function listTemplateExamples(): Promise<ExampleListBody> {
	return api<ExampleListBody>('/templates/examples');
}

/** `POST /files` reply: the content-addressed upload record. */
export interface UploadedFileRecord {
	id: string;
	hash: string;
}

/**
 * `POST /files`: multipart upload with a single `file` field. The archive is
 * validated server-side (paths, links, extension allowlist, root manifest).
 */
export function uploadTemplateArchive(
	archive: Uint8Array<ArrayBuffer>
): Promise<UploadedFileRecord> {
	const form = new FormData();
	form.append('file', new Blob([archive], { type: 'application/x-tar' }), 'template.tar');
	return apiMultipart<UploadedFileRecord>('/files', form);
}

/** `POST /templates` body (`handlers.rs CreateTemplateBody`). */
export interface CreateTemplateInput {
	name: string;
	display_name?: string;
	description?: string;
	icon?: string;
	provisioner?: string;
	max_port_share_level?: AppSharingLevel;
	/**
	 * Initial browser-only connection policy. Omitted keeps the schema
	 * default (false: every connection path stays available, subject to
	 * RBAC). The template settings editor can change it later.
	 */
	browser_only?: boolean;
}

/** `POST /templates`: creates the template with no versions yet. */
export function createTemplate(input: CreateTemplateInput): Promise<TemplateRecord> {
	return api<TemplateRecord>('/templates', { method: 'POST', body: input });
}

/** Shared fields of `POST /templates/{id}/versions`; the source is additive. */
interface CreateTemplateVersionFields {
	name?: string;
	message?: string;
	/** Classic template variable values, not rich/build parameter values. */
	variable_values?: Record<string, string>;
	/** @deprecated Use `variable_values`; retained for older API callers. */
	parameter_values?: Record<string, string>;
	/** Inherit explicit classic values from a version of the same template. */
	inherit_variables_from_version_id?: string;
	/**
	 * Provisioner routing tags for the import job. Omit the key to inherit
	 * the template's active-version import tags (organization default with
	 * no active version); a map — `{}` included — overrides inheritance.
	 * Reserved `scope`/`owner` are re-pinned server-side; a foreign
	 * submitted `owner` refuses with `provisioner_tags.owner` before the
	 * version row exists.
	 */
	provisioner_tags?: Record<string, string>;
}

/**
 * `POST /templates/{id}/versions` body: exactly one source — an uploaded
 * `file_id` or an embedded starter `example_id` (the server persists the
 * shipped starter bytes as a file row, so the version keeps a source link).
 */
export type CreateTemplateVersionInput = CreateTemplateVersionFields &
	({ file_id: string; example_id?: never } | { example_id: string; file_id?: never });

/** `POST /templates/{id}/versions`: enqueues the import job (201). */
export function createTemplateVersion(
	templateId: string,
	input: CreateTemplateVersionInput
): Promise<TemplateVersionRecord> {
	return api<TemplateVersionRecord>(`/templates/${encodeURIComponent(templateId)}/versions`, {
		method: 'POST',
		body: input,
	});
}

/**
 * `PUT /templates/{id}/versions/active`: point the template at a succeeded
 * version. The server rejects versions whose import did not succeed.
 */
export function activateTemplateVersion(
	templateId: string,
	versionId: string
): Promise<TemplateRecord> {
	return api<TemplateRecord>(`/templates/${encodeURIComponent(templateId)}/versions/active`, {
		method: 'PUT',
		body: { version_id: versionId },
	});
}

/**
 * `PATCH /templates/{id}` merge document (`libredev-types UpdateTemplateRequest`
 * minus the fields this deployment rejects). Only present keys change; the
 * server refuses renames while `allow_renames` is false on the row.
 */
export interface UpdateTemplateInput {
	name?: string;
	display_name?: string;
	description?: string;
	icon?: string;
	/** Non-empty marks the template deprecated; empty clears the mark. */
	deprecation_message?: string;
	allow_renames?: boolean;
	max_port_share_level?: AppSharingLevel;
	/**
	 * Lifecycle-policy merge keys. Absent (never sent for an untouched
	 * field) keeps the stored value; zero is the explicit DISABLED write.
	 * The server refuses negatives with a validation 400.
	 */
	failure_ttl_ms?: number;
	dormant_after_ms?: number;
	auto_delete_when_dormant_ms?: number;
	activity_bump_ms?: number;
	allow_user_cancel_jobs?: boolean;
	/**
	 * Browser-only connection policy. Absent keeps the stored value;
	 * `true` makes this template's workspaces refuse non-browser
	 * connections (raw SSH, TCP port forward, non-session terminal
	 * tickets, desktop SSH transports), `false` restores them. Saved
	 * values apply to EXISTING workspaces at their next connection
	 * attempt — the boundary reads the template row live.
	 */
	browser_only?: boolean;
}

/** `PATCH /templates/{id}`: metadata update under template `update` RBAC. */
export function updateTemplate(
	templateId: string,
	input: UpdateTemplateInput
): Promise<TemplateRecord> {
	return api<TemplateRecord>(`/templates/${encodeURIComponent(templateId)}`, {
		method: 'PATCH',
		body: input,
	});
}

/**
 * `DELETE /templates/{id}` under template `delete` RBAC. Without `force`
 * the server answers 409 (message lists the live workspaces) while any
 * non-prebuild workspace still consumes the template; `force` deletes the
 * template anyway, leaving those workspaces and their pinned versions
 * intact. A 204 carries no body.
 */
export function deleteTemplate(
	templateId: string,
	options: { force?: boolean } = {}
): Promise<void> {
	const qs = options.force ? '?force=true' : '';
	return api<void>(`/templates/${encodeURIComponent(templateId)}${qs}`, { method: 'DELETE' });
}

/**
 * `PATCH /templates/{id}/versions/{versionId}`: archive or unarchive.
 * Archiving the template's active version answers 409 until another
 * version is promoted; unarchiving is unconditional.
 */
export function setTemplateVersionArchived(
	templateId: string,
	versionId: string,
	archived: boolean
): Promise<TemplateVersionRecord> {
	return api<TemplateVersionRecord>(
		`/templates/${encodeURIComponent(templateId)}/versions/${encodeURIComponent(versionId)}`,
		{ method: 'PATCH', body: { archived } }
	);
}

/** Reply of the bulk cleanup: ids this call archived, oldest first. */
export interface CleanupTemplateVersionsResult {
	archived_version_ids: string[];
}

/**
 * `POST /templates/{id}/versions/cleanup` under template `manage` scope and
 * update RBAC: bulk-archive every version no live workspace consumes through
 * its NEWEST build. The eligibility predicate is server-enforced — the
 * active version and newest-build consumers are never archived, already
 * archived versions never change again, and no body can name versions;
 * `failedOnly` only narrows the sweep to failed imports. The reply carries
 * exactly the ids this call archived, so a replay answers an empty list.
 */
export function cleanupTemplateVersions(
	templateId: string,
	options: { failedOnly?: boolean } = {}
): Promise<CleanupTemplateVersionsResult> {
	return api<CleanupTemplateVersionsResult>(
		`/templates/${encodeURIComponent(templateId)}/versions/cleanup`,
		{ method: 'POST', body: { failed_only: options.failedOnly ?? false } }
	);
}

export interface WaitForTemplateVersionOptions {
	fetchVersion?: (versionId: string) => Promise<TemplateVersionRecord>;
	sleep?: (ms: number) => Promise<void>;
	now?: () => number;
	pollIntervalMs?: number;
	timeoutMs?: number;
	onStatus?: (status: string) => void;
}

const defaultSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Wait for an immutable version's import and return it only after success. */
export async function waitForTemplateVersion(
	initial: TemplateVersionRecord,
	options: WaitForTemplateVersionOptions = {}
): Promise<TemplateVersionRecord> {
	const fetchVersion = options.fetchVersion ?? getTemplateVersion;
	const sleep = options.sleep ?? defaultSleep;
	const now = options.now ?? Date.now;
	const pollIntervalMs = options.pollIntervalMs ?? 2_000;
	const timeoutMs = options.timeoutMs ?? 300_000;
	const deadline = now() + timeoutMs;
	let settled = initial;

	while (!['succeeded', 'failed', 'canceled'].includes(settled.job_status)) {
		if (now() > deadline) {
			throw new Error(
				`The import for version ${settled.name || settled.id} did not settle in time`
			);
		}
		options.onStatus?.(`Waiting for the import job (${settled.job_status})…`);
		await sleep(pollIntervalMs);
		settled = await fetchVersion(settled.id);
	}
	if (settled.job_status !== 'succeeded') {
		throw new Error(`The version import ${settled.job_status}; fix the template and publish again`);
	}
	return settled;
}

export interface PublishedTemplateVersion {
	version: TemplateVersionRecord;
	template: TemplateRecord;
}

/** Create, import, and activate a new version through the existing API flow. */
export async function publishTemplateVersion(
	templateId: string,
	input: CreateTemplateVersionInput,
	options: WaitForTemplateVersionOptions = {}
): Promise<PublishedTemplateVersion> {
	options.onStatus?.('Creating the template version…');
	const created = await createTemplateVersion(templateId, input);
	options.onStatus?.('Waiting for the import job…');
	const version = await waitForTemplateVersion(created, options);
	options.onStatus?.('Activating the version…');
	const template = await activateTemplateVersion(templateId, version.id);
	return { version, template };
}
