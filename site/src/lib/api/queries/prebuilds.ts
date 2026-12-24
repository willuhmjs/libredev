import { queryOptions, type CreateMutationOptions } from '@tanstack/svelte-query';
import {
	deletePrebuildPool,
	getReconciliationState,
	invalidateActiveVersionPresets,
	invalidateTemplatePreset,
	listPrebuildPoolStatuses,
	listPrebuildPools,
	putPrebuildPool,
	setReconciliationPaused,
	type BulkPresetInvalidation,
	type PrebuildPool,
	type PrebuildReconciliationState,
	type PresetInvalidation,
	type UpsertPrebuildPool,
} from '../prebuilds';

export const prebuildKeys = {
	all: ['prebuilds'] as const,
	pools: (templateId: string) => [...prebuildKeys.all, 'pools', templateId] as const,
	statuses: (templateId: string) => [...prebuildKeys.all, 'statuses', templateId] as const,
	reconciliation: ['prebuilds', 'reconciliation'] as const,
};

/**
 * `GET /templates/{id}/prebuild-pools`. The reconciler converges on its own
 * 60 s sweep, so a short stale window plus explicit invalidation after pool
 * writes is enough; no client-side polling.
 */
export const prebuildPoolsQueryOptions = (templateId: string | undefined) =>
	queryOptions({
		queryKey: prebuildKeys.pools(templateId ?? ''),
		queryFn: () => listPrebuildPools(templateId ?? ''),
		enabled: Boolean(templateId),
		staleTime: 15_000,
		retry: 0,
	});

/** `GET /templates/{id}/prebuild-pools/status`: reconciler health per pool. */
export const prebuildPoolStatusesQueryOptions = (templateId: string | undefined) =>
	queryOptions({
		queryKey: prebuildKeys.statuses(templateId ?? ''),
		queryFn: () => listPrebuildPoolStatuses(templateId ?? ''),
		enabled: Boolean(templateId),
		staleTime: 15_000,
		retry: 0,
	});

/**
 * `PUT /templates/{id}/prebuild-pools` (200, upsert per preset). Errors worth
 * surfacing inline: 400 validation (counts, cron, timezone, preset), 403
 * outside the template's organization, and 409 when the template has no
 * active version to attach prebuilds to.
 *
 * The template id arrives as a getter because the template query may not have
 * resolved when the page initializes; the getter reads the latest id when the
 * mutation runs.
 */
export const putPrebuildPoolMutationOptions = (
	getTemplateId: () => string | undefined
): CreateMutationOptions<PrebuildPool, Error, UpsertPrebuildPool> => ({
	mutationKey: [...prebuildKeys.all, 'put'] as const,
	mutationFn: (input) => {
		const templateId = getTemplateId();
		if (!templateId) throw new Error('Missing template id');
		return putPrebuildPool(templateId, input);
	},
});

/** `DELETE /templates/{id}/prebuild-pools/{poolId}`; 204, retires live members. */
export const deletePrebuildPoolMutationOptions = (
	getTemplateId: () => string | undefined
): CreateMutationOptions<void, Error, string> => ({
	mutationKey: [...prebuildKeys.all, 'delete'] as const,
	mutationFn: (poolId) => {
		const templateId = getTemplateId();
		if (!templateId) throw new Error('Missing template id');
		return deletePrebuildPool(templateId, poolId);
	},
});

/**
 * `POST /templates/{id}/presets/{presetId}/invalidate`: stamp the preset's
 * durable invalidation; the next sweep drains affected warm members and
 * refills fresh. Errors worth surfacing inline: 403 (insufficient template
 * rights) and 404 (foreign template or preset).
 */
export const invalidateTemplatePresetMutationOptions = (
	getTemplateId: () => string | undefined
): CreateMutationOptions<PresetInvalidation, Error, string> => ({
	mutationKey: [...prebuildKeys.all, 'invalidate'] as const,
	mutationFn: (presetId) => {
		const templateId = getTemplateId();
		if (!templateId) throw new Error('Missing template id');
		return invalidateTemplatePreset(templateId, presetId);
	},
});

/**
 * `POST /templates/{id}/prebuilds/invalidate`: atomically stamp every preset
 * of the template's active version and return the stamped ids. The sweep is
 * level-triggered on the server, so one call is the whole operation — no
 * per-preset client-side loop. Errors worth surfacing inline: 403
 * (insufficient template rights), 404 (foreign template — existence hidden,
 * PAT ceilings included), and 409 (no active version to invalidate).
 */
export const invalidateActiveVersionPresetsMutationOptions = (
	getTemplateId: () => string | undefined
): CreateMutationOptions<BulkPresetInvalidation, Error, void> => ({
	mutationKey: [...prebuildKeys.all, 'invalidate-active'] as const,
	mutationFn: () => {
		const templateId = getTemplateId();
		if (!templateId) throw new Error('Missing template id');
		return invalidateActiveVersionPresets(templateId);
	},
});

/**
 * `GET /prebuilds/reconciliation`: the durable global pause state. Gated on
 * deployment-read RBAC; a 403 is a normal outcome for pool admins who are
 * not deployment admins, so the consumer hides the control on error rather
 * than alerting.
 */
export const reconciliationQueryOptions = () =>
	queryOptions({
		queryKey: prebuildKeys.reconciliation,
		queryFn: () => getReconciliationState(),
		staleTime: 15_000,
		retry: 0,
	});

/** `PUT /prebuilds/reconciliation`: freeze or resume the sweep deployment-wide. */
export const setReconciliationPausedMutationOptions = (): CreateMutationOptions<
	PrebuildReconciliationState,
	Error,
	boolean
> => ({
	mutationKey: [...prebuildKeys.all, 'reconciliation'] as const,
	mutationFn: (paused) => setReconciliationPaused(paused),
});
