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
 *   GET  /templates/{templateId}/versions/{versionId} (VersionRecord; nested listing-tree alias)
 *   GET  /versions/{versionId}                   (VersionRecord; canonical flat read, spec 02)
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

import { api, apiMultipart } from './client';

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

/** `GET /versions/{versionId}`: the canonical flat version read (spec 02
 * route map). The nested `GET /templates/{templateId}/versions/{versionId}`
 * stays the listing-tree form; both return the same body and a version is
 * visible exactly when its template is, so the flat path needs no template
 * id. */
export function getTemplateVersion(versionId: string): Promise<TemplateVersionRecord> {
	return api<TemplateVersionRecord>(`/versions/${encodeURIComponent(versionId)}`);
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
export function uploadTemplateArchive(archive: Uint8Array<ArrayBuffer>): Promise<UploadedFileRecord> {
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
}

/** `POST /templates`: creates the template with no versions yet. */
export function createTemplate(input: CreateTemplateInput): Promise<TemplateRecord> {
	return api<TemplateRecord>('/templates', { method: 'POST', body: input });
}

/** `POST /templates/{id}/versions` body: exactly one of file/example source. */
export interface CreateTemplateVersionInput {
	file_id: string;
	name?: string;
	message?: string;
}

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
