import { queryOptions, type CreateMutationOptions } from '@tanstack/svelte-query';
import { ApiError } from '../client';
import {
	cancelProvisionerJob,
	getProvisionerJob,
	listProvisionerJobs,
	provisionerJobsWireParams,
	type ProvisionerJobsFilter,
} from '../provisioners';
import type { Job } from '../types.gen';

/**
 * `GET /provisioner-jobs`: keyset page over the queue, newest first. The
 * wire params ride the query key, so changing any filter (multi-values
 * included) refetches and the key can never drift from the request. The
 * daemon inventory query lives with the directory lane
 * (`queries/directories.ts` provisionersQueryOptions).
 */
export const provisionerJobsQueryOptions = (filter: ProvisionerJobsFilter = {}) =>
	queryOptions({
		queryKey: ['provisioner-jobs', 'page', provisionerJobsWireParams(filter)] as const,
		queryFn: () => listProvisionerJobs({ ...filter, after: undefined }),
		retry: 0,
	});

/**
 * `GET /provisioner-jobs/{job}`: one job. Pending, running, or canceling
 * jobs keep a 5 s poll so the queue position and the terminal transition
 * surface without a manual refresh.
 */
export const provisionerJobQueryOptions = (id: string | undefined) =>
	queryOptions({
		queryKey: ['provisioner-jobs', 'detail', id ?? ''] as const,
		queryFn: () => getProvisionerJob(id ?? ''),
		enabled: Boolean(id),
		refetchInterval: (query) => {
			const status = query.state.data?.status;
			return status === undefined ||
				status === 'pending' ||
				status === 'running' ||
				status === 'canceling'
				? 5_000
				: false;
		},
		retry: 0,
	});

/**
 * `POST /provisioner-jobs/{job}/cancel`. Resolves with the updated job:
 * `canceled` (was unclaimed) or `canceling` (the daemon must still observe
 * it). Callers invalidate the `['provisioner-jobs']` prefix on success.
 */
export const cancelProvisionerJobMutationOptions = (): CreateMutationOptions<
	Job,
	ApiError,
	string
> => ({
	mutationKey: ['provisioner-jobs', 'cancel'] as const,
	mutationFn: (id) => cancelProvisionerJob(id),
});
