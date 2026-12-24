/**
 * Prebuild pool API. Field-for-field against the delivered server module
 * `crates/libredev-server/src/prebuilds/{handlers.rs,claim.rs}` plus the DTOs
 * in `crates/libredev-types/src/templates.rs`, mounted under /api/v1 at:
 *
 *   GET    /templates/{templateId}/prebuild-pools           (PrebuildPool[])
 *   PUT    /templates/{templateId}/prebuild-pools           (200, PrebuildPool)
 *   GET    /templates/{templateId}/prebuild-pools/status    (PrebuildPoolStatus[])
 *   DELETE /templates/{templateId}/prebuild-pools/{poolId}  (204)
 *   GET    /templates/{templateId}/presets                  (TemplatePreset[])
 *   GET    /templates/{templateId}/versions/{versionId}/presets (TemplatePreset[])
 *   POST   /templates/{templateId}/presets/{presetId}/invalidate (200, stamp view)
 *   POST   /templates/{templateId}/prebuilds/invalidate (200, bulk stamp sweep)
 *   GET    /prebuilds/reconciliation                        ({reconciliation_paused})
 *   PUT    /prebuilds/reconciliation                        ({reconciliation_paused})
 *   POST   /workspaces/claim-prebuild                       (200, WorkspaceView)
 *
 * Wire-contract notes (pinned against the delivered handlers):
 * - `PUT` is an upsert keyed by `(template_id, preset_id)` and answers 200,
 *   never 201; an admin write also re-arms a pool the reconciler froze
 *   (`hard_limited` exits only through this route).
 * - `PUT` requires the template to have an active version (409 otherwise) and
 *   `preset_id` to name a preset of that active version (400 validation);
 *   `min_ready >= 0`, `max_ready >= min_ready`, `schedule_cron` is a
 *   five-field cron, `schedule_timezone` is a validated IANA name (UTC when blank).
 * - `POST /workspaces/claim-prebuild` answers 200 for BOTH outcomes: a warm
 *   claim and the cold create-or-claim fallback (same shape as a successful
 *   `POST /workspaces`). `pool_id` is accepted but not used for selection;
 *   pools are addressed by `(template, preset, parameters)`.
 * - Pool and preset routes apply the shared scoped template authorizer
 *   (role grants ∩ credential scope, creator floor, template ACLs): writes
 *   additionally need the `template:manage` token scope, reads no scope. A
 *   template the caller cannot read answers 404 (existence hidden); a
 *   readable template with insufficient rights answers 403. The claim needs
 *   `workspace:create` and refuses deprecated templates with 409. The
 *   reconciliation routes gate on deployment RBAC and fail closed for
 *   resource-restricted PATs.
 */

import { api } from './client';
import type {
	ClaimPrebuildRequest,
	PrebuildPool,
	PrebuildPoolStatus,
	TemplatePreset,
	UpsertPrebuildPool,
} from './types.gen';
import type { WorkspaceView } from './workspaces';

export type {
	ClaimPrebuildRequest,
	PrebuildPool,
	PrebuildPoolStatus,
	TemplatePreset,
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

/**
 * `GET /templates/{templateId}/presets`: the parameter presets of the
 * template's ACTIVE version — exactly the version `POST /workspaces` builds
 * when no explicit version is pinned. Ordered by name; `default_values` are
 * the preset's parameter pins; at most one preset per version carries
 * `is_default`. Empty array means the template offers no presets. Gated on
 * template visibility (foreign/unknown ids answer 404).
 */
export function listTemplatePresets(templateId: string): Promise<TemplatePreset[]> {
	return api<TemplatePreset[]>(`/templates/${encodeURIComponent(templateId)}/presets`);
}

/**
 * `GET /templates/{templateId}/versions/{versionId}/presets`: the parameter
 * presets of ONE specific version — the enumeration behind pinning a version
 * in a creation form (the server only accepts a `preset_id` naming a preset
 * of the version being built). Same `TemplatePreset[]` shape, ordering, and
 * per-version `is_default` as the active-version route; a version without
 * presets answers the empty array regardless of import state. A foreign or
 * unknown template/version pair answers 404 (existence hidden), as does an
 * unreadable template. The active-version route above stays the
 * compatibility/default enumeration.
 */
export function listTemplateVersionPresets(
	templateId: string,
	versionId: string
): Promise<TemplatePreset[]> {
	return api<TemplatePreset[]>(
		`/templates/${encodeURIComponent(templateId)}/versions/${encodeURIComponent(versionId)}/presets`
	);
}

/**
 * `POST /templates/{templateId}/presets/{presetId}/invalidate` (200): stamp
 * the preset's durable invalidation instant. Template `Update` RBAC plus the
 * `template:manage` token scope. The next reconciliation sweep drains every
 * warm member of the preset created before the stamp and refills fresh;
 * claimed workspaces belong to their users and are never touched. Idempotent
 * (each call re-stamps to now). Foreign/unknown template or a preset of
 * another template answers 404.
 */
export interface PresetInvalidation {
	preset_id: string;
	invalidated_at: string;
}

export function invalidateTemplatePreset(
	templateId: string,
	presetId: string
): Promise<PresetInvalidation> {
	return api<PresetInvalidation>(
		`/templates/${encodeURIComponent(templateId)}/presets/${encodeURIComponent(presetId)}/invalidate`,
		{ method: 'POST' }
	);
}

/**
 * `POST /templates/{templateId}/prebuilds/invalidate` (200): atomically stamp
 * EVERY preset of the template's active version with one shared invalidation
 * instant and return the stamped ids. Same `Update` RBAC and `template:manage`
 * scope as the per-preset route (foreign/unreadable templates and
 * foreign-allow-listed PATs answer 404; readable-but-insufficient answers 403).
 * The next reconciliation sweep drains every warm member created before the
 * stamp across all of the version's pools and refills fresh; claimed
 * workspaces are never touched. Idempotent (each call re-stamps to now). An
 * active version without presets is the successful empty sweep; a template
 * with no active version answers 409 (the pool-write conflict).
 */
export interface BulkPresetInvalidation {
	active_version_id: string;
	invalidated_at: string;
	preset_ids: string[];
}

export function invalidateActiveVersionPresets(
	templateId: string
): Promise<BulkPresetInvalidation> {
	return api<BulkPresetInvalidation>(
		`/templates/${encodeURIComponent(templateId)}/prebuilds/invalidate`,
		{ method: 'POST' }
	);
}

/** Wire view of the durable deployment-wide reconciliation pause. */
export interface PrebuildReconciliationState {
	reconciliation_paused: boolean;
}

/**
 * `GET /prebuilds/reconciliation`: whether the reconciliation sweep is
 * paused deployment-wide (deployment-read RBAC; resource-restricted PATs and
 * non-admins answer 403 — the settings surface simply hides the control).
 */
export function getReconciliationState(): Promise<PrebuildReconciliationState> {
	return api<PrebuildReconciliationState>('/prebuilds/reconciliation');
}

/**
 * `PUT /prebuilds/reconciliation`: freeze (`paused: true`) or resume the
 * reconciliation sweep deployment-wide. Durable across restarts; claims and
 * pool writes keep working while paused. Deployment-update RBAC.
 */
export function setReconciliationPaused(paused: boolean): Promise<PrebuildReconciliationState> {
	return api<PrebuildReconciliationState>('/prebuilds/reconciliation', {
		method: 'PUT',
		body: { paused },
	});
}
