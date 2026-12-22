/**
 * Prebuild pool API. Field-for-field against the delivered server module
 * `crates/libredev-server/src/prebuilds/{handlers.rs,claim.rs}` plus the DTOs
 * in `crates/libredev-types/src/templates.rs`, mounted under /api/v1 at:
 *
 *   GET    /templates/{templateId}/prebuild-pools           (PrebuildPool[])
 *   PUT    /templates/{templateId}/prebuild-pools           (200, PrebuildPool)
 *   GET    /templates/{templateId}/prebuild-pools/status    (PrebuildPoolStatus[])
 *   DELETE /templates/{templateId}/prebuild-pools/{poolId}  (204)
 *   POST   /workspaces/claim-prebuild                       (200, WorkspaceView)
 *
 * Wire-contract notes (pinned against the delivered handlers):
 * - `PUT` is an upsert keyed by `(template_id, preset_id)` and answers 200,
 *   never 201; an admin write also re-arms a pool the reconciler froze
 *   (`hard_limited` exits only through this route).
 * - `PUT` requires the template to have an active version (409 otherwise) and
 *   `preset_id` to name a preset of that active version (400 validation);
 *   `min_ready >= 0`, `max_ready >= min_ready`, `schedule_cron` is a
 *   five-field cron, `schedule_timezone` is an IANA name shape (UTC today).
 * - `POST /workspaces/claim-prebuild` answers 200 for BOTH outcomes: a warm
 *   claim and the cold create-or-claim fallback (same shape as a successful
 *   `POST /workspaces`). `pool_id` is accepted but not used for selection;
 *   pools are addressed by `(template, preset, parameters)`.
 * - The pool routes need the `template:manage` token scope plus membership in
 *   the template's organization (site owners bypass); foreign templates
 *   answer 403 and unknown ids 404. The claim needs `workspace:create`.
 */

import { api } from './client';
import type {
	ClaimPrebuildRequest,
	PrebuildPool,
	PrebuildPoolStatus,
	UpsertPrebuildPool,
} from './types.gen';
import type { WorkspaceView } from './workspaces';

export type {
	ClaimPrebuildRequest,
	PrebuildPool,
	PrebuildPoolStatus,
	UpsertPrebuildPool,
} from './types.gen';

/** Reconciler pool-health vocabulary (`prebuilds/mod.rs` pool status values). */
export const PREBUILD_POOL_STATUSES = [
	'healthy',
	'backoff',
	'hard_limited',
	'validation_failed',
] as const;
export type PrebuildPoolHealth = (typeof PREBUILD_POOL_STATUSES)[number] | 'unknown';

/** Map an open wire string onto the closed reconciler vocabulary; unknowns stay unknown. */
export function prebuildPoolHealth(status: string): PrebuildPoolHealth {
	return (PREBUILD_POOL_STATUSES as readonly string[]).includes(status)
		? (status as PrebuildPoolHealth)
		: 'unknown';
}

/** Short human labels for the pool-health chip. */
export const PREBUILD_POOL_HEALTH_LABELS: Record<PrebuildPoolHealth, string> = {
	healthy: 'Healthy',
	backoff: 'Backing off',
	hard_limited: 'Failure-limited',
	validation_failed: 'Validation failed',
	unknown: 'Unknown',
};

/** `GET /templates/{id}/prebuild-pools`: every live pool of one template. */
export function listPrebuildPools(templateId: string): Promise<PrebuildPool[]> {
	return api<PrebuildPool[]>(`/templates/${encodeURIComponent(templateId)}/prebuild-pools`);
}

/**
 * `GET /templates/{id}/prebuild-pools/status`: reconciler health per pool,
 * including the preset display name (the pool row itself only carries the
 * preset id, and the delivered API has no preset-enumeration route).
 */
export function listPrebuildPoolStatuses(templateId: string): Promise<PrebuildPoolStatus[]> {
	return api<PrebuildPoolStatus[]>(
		`/templates/${encodeURIComponent(templateId)}/prebuild-pools/status`
	);
}

/**
 * `PUT /templates/{id}/prebuild-pools` (200, upsert per preset). Also the
 * only exit from `hard_limited`: every accepted write re-arms the pool.
 */
export function putPrebuildPool(
	templateId: string,
	request: UpsertPrebuildPool
): Promise<PrebuildPool> {
	return api<PrebuildPool>(`/templates/${encodeURIComponent(templateId)}/prebuild-pools`, {
		method: 'PUT',
		body: request,
	});
}

/**
 * `DELETE /templates/{id}/prebuild-pools/{poolId}` (204): soft-deletes the
 * pool and retires every live member through the standard delete build;
 * already-claimed workspaces belong to users and are never touched.
 */
export function deletePrebuildPool(templateId: string, poolId: string): Promise<void> {
	return api<void>(
		`/templates/${encodeURIComponent(templateId)}/prebuild-pools/${encodeURIComponent(poolId)}`,
		{ method: 'DELETE' }
	);
}

/**
 * `POST /workspaces/claim-prebuild` (200 either way): claims the oldest
 * matching warm member or cold-creates the workspace. The SPA create form
 * reaches the same logic through `POST /workspaces` with a `preset_id`, so
 * this method exists for API-parity callers; the claim stays invisible to
 * the user beyond the workspace starting instantly.
 */
export function claimPrebuild(request: ClaimPrebuildRequest): Promise<WorkspaceView> {
	return api<WorkspaceView>('/workspaces/claim-prebuild', { method: 'POST', body: request });
}
