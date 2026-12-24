/**
 * Provisioner administration API against the delivered server module
 * `crates/libredev-server/src/provisioners/`, mounted at:
 *
 *   GET  /provisioners                       (Provisioner[], plain array)
 *   GET  /provisioner-jobs                   (Page<Job>; filters kind, status,
 *                                             ids, tags, initiator,
 *                                             organization_id, limit, after)
 *   GET  /provisioner-jobs/{job}             (Job, with live queue position)
 *   POST /provisioner-jobs/{job}/cancel      (Job; PATCH alias)
 *   GET  /provisioners/keys                  (Page<ProvisionerKey>)
 *   POST /provisioners/keys?organization_id  (CreatedProvisionerKey, with the
 *                                             one-time daemon token)
 *   DELETE /provisioners/keys/{key}          (the removed ProvisionerKey)
 *
 * Wire-contract notes: rows are gated per row by RBAC; jobs outside the
 * caller's grants answer 404, and cancel of a visible but non-updatable job
 * answers 403. Cancellation is cooperative: an unclaimed job becomes
 * `canceled`, a claimed one becomes `canceling` until its daemon reports
 * terminal. Terminal jobs answer 409 on cancel. Key names are unique per
 * organization (case-insensitive; 409 when taken), the minted token appears
 * only in the create response, and delete is revocation. The job-log path
 * (`/provisioner-jobs/{job}/logs`) is deliberately NOT mounted server-side —
 * nothing here may call it.
 */

import { api } from './client';
import { list, type ListParams } from './list';
import type { Job, Page, ProvisionerKey } from './types.gen';

/**
 * `GET /provisioner-jobs` filters; empty values are not sent. `kind` and
 * `status` accept one exact label or several (any-of): `template_version_import`
 * / `workspace_build` / `template_version_dry_run`, and `pending` / `running` /
 * `succeeded` / `canceling` / `canceled` / `failed`. `ids` selects exact job
 * ids, `tags` is an exact containment map (a job matches when its tags carry
 * every pair), and `initiator` pins one initiator id. The server parses
 * repeated and comma-separated values identically, so multi-values ride as one
 * comma-separated parameter; tag names and values must not themselves contain
 * `,` or `=` (the server-side wire grammar splits on `,` and the first `=`).
 */
export interface ProvisionerJobsFilter {
	kind?: string | string[];
	status?: string | string[];
	ids?: string[];
	tags?: Record<string, string>;
	initiator?: string;
	organizationId?: string;
	limit?: number;
	after?: string;
}

/**
 * Wire query params for a jobs filter (cursor-free): the single place that
 * turns the filter into query keys, shared by the API call and the query
 * key so the request and its cache identity can never drift. Empty values
 * normalize to `undefined` and are dropped by `list()`.
 */
export function provisionerJobsWireParams(filter: ProvisionerJobsFilter = {}): ListParams {
	const joined = (value?: string | string[]): string | undefined => {
		const raw = Array.isArray(value) ? value.filter((entry) => entry !== '').join(',') : value;
		return raw ? raw : undefined;
	};
	const pairs = Object.entries(filter.tags ?? {})
		.filter(([name, value]) => name !== '' && value !== '')
		.map(([name, value]) => `${name}=${value}`);
	return {
		kind: joined(filter.kind),
		status: joined(filter.status),
		ids: joined(filter.ids),
		tags: pairs.length > 0 ? pairs.join(',') : undefined,
		initiator: filter.initiator || undefined,
		organization_id: filter.organizationId || undefined,
		limit: filter.limit
	};
}

export function listProvisionerJobs(
	filter: ProvisionerJobsFilter = {},
	fetchImpl?: typeof globalThis.fetch
): Promise<Page<Job>> {
	return list<Job>(
		'/provisioner-jobs',
		{ ...provisionerJobsWireParams(filter), after: filter.after },
		fetchImpl
	);
}

/** `GET /provisioner-jobs/{job}`: one job with queue position + workers. */
export function getProvisionerJob(id: string, fetchImpl?: typeof globalThis.fetch): Promise<Job> {
	return api<Job>(`/provisioner-jobs/${encodeURIComponent(id)}`, { fetch: fetchImpl });
}

/**
 * `POST /provisioner-jobs/{job}/cancel`: cooperative cancellation. Resolves
 * with the updated job; `canceling` means the daemon still has to observe
 * the cancel.
 */
export function cancelProvisionerJob(
	id: string,
	fetchImpl?: typeof globalThis.fetch
): Promise<Job> {
	return api<Job>(`/provisioner-jobs/${encodeURIComponent(id)}/cancel`, {
		method: 'POST',
		fetch: fetchImpl,
	});
}

/** Terminal statuses: cancel would answer 409 and the queue badge is final. */
export const TERMINAL_JOB_STATUSES: ReadonlySet<string> = new Set([
	'succeeded',
	'canceled',
	'failed',
]);

/** `POST /provisioners/keys` body (the organization rides the query). */
export interface CreateProvisionerKeyRequest {
	name: string;
	tags?: Record<string, string>;
}

/** Create response: the row plus the token shown exactly once. */
export interface CreatedProvisionerKey {
	key: ProvisionerKey;
	token: string;
}

/** `GET /provisioners/keys` filters; empty values are not sent. */
export interface ProvisionerKeysFilter {
	organizationId?: string;
	limit?: number;
	after?: string;
}

/**
 * `GET /provisioners/keys`: organization-scoped daemon credentials,
 * oldest first. Never carries a secret — the plaintext exists only in the
 * create response.
 */
export function listProvisionerKeys(
	filter: ProvisionerKeysFilter = {},
	fetchImpl?: typeof globalThis.fetch
): Promise<Page<ProvisionerKey>> {
	return list<ProvisionerKey>(
		'/provisioners/keys',
		{
			organization_id: filter.organizationId,
			limit: filter.limit,
			after: filter.after,
		},
		fetchImpl
	);
}

/**
 * `POST /provisioners/keys?organization_id=…`: mint a scoped key. The
 * returned token is the complete `ldv_pr_` daemon credential and is only
 * ever delivered in this response; losing it means delete + create.
 */
export function createProvisionerKey(
	organizationId: string,
	request: CreateProvisionerKeyRequest,
	fetchImpl?: typeof globalThis.fetch
): Promise<CreatedProvisionerKey> {
	return api<CreatedProvisionerKey>(
		`/provisioners/keys?organization_id=${encodeURIComponent(organizationId)}`,
		{ method: 'POST', body: request, fetch: fetchImpl }
	);
}

/**
 * `DELETE /provisioners/keys/{key}`: revocation. Connected daemons using
 * the key drop out of service within the heartbeat budget; resolves with
 * the removed row.
 */
export function deleteProvisionerKey(
	id: string,
	fetchImpl?: typeof globalThis.fetch
): Promise<ProvisionerKey> {
	return api<ProvisionerKey>(`/provisioners/keys/${encodeURIComponent(id)}`, {
		method: 'DELETE',
		fetch: fetchImpl,
	});
}
