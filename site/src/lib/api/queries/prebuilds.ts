import { queryOptions, type CreateMutationOptions } from '@tanstack/svelte-query';
import {
	deletePrebuildPool,
	listPrebuildPoolStatuses,
	listPrebuildPools,
	putPrebuildPool,
	type PrebuildPool,
	type UpsertPrebuildPool,
} from '../prebuilds';

export const prebuildKeys = {
	all: ['prebuilds'] as const,
	pools: (templateId: string) => [...prebuildKeys.all, 'pools', templateId] as const,
	statuses: (templateId: string) => [...prebuildKeys.all, 'statuses', templateId] as const,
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
 * The template id arrives as a getter: svelte-query freezes the options
 * object at `createMutation` time, so pages must not bake a not-yet-loaded
 * derived id into the closure (the getter reads it at mutation time).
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
