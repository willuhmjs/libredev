import { queryOptions, type CreateMutationOptions, type QueryClient } from '@tanstack/svelte-query';
import {
	deleteDevcontainer,
	isDevcontainerStatusInFlight,
	listAgentDevcontainers,
	recreateDevcontainer,
	watchAgentDevcontainers,
	type Devcontainer,
} from '../devcontainers';
import type { StreamHandle, StreamStatus } from '../stream';

export const devcontainerKeys = {
	all: ['devcontainers'] as const,
	list: (agentId: string) => [...devcontainerKeys.all, 'list', agentId] as const,
};

// ---------------------------------------------------------------------------
// Realtime follow (spec 38 section 18 watch row, spec 21 conventions)
// ---------------------------------------------------------------------------

interface Follower {
	handle: StreamHandle;
	/** Refcount so several panels on one page share one watch per parent. */
	refs: number;
}

const followers = new Map<string, Follower>();

/**
 * Follow `agentId`'s `GET /agents/{id}/devcontainers/watch` stream (refcount
 * per parent agent). Spec 38 makes the watch full-row events, but the same
 * honesty as the workspace follow applies: frames invalidate the list query
 * rather than patching the cache, so a lost frame costs one refetch. When
 * the route is not mounted `openEventStream` degrades to `polling` and the
 * refetch intervals below stay the source of truth.
 */
export function followAgentDevcontainers(agentId: string, queryClient: QueryClient): void {
	const existing = followers.get(agentId);
	if (existing) {
		existing.refs += 1;
		return;
	}
	const invalidate = () => {
		void queryClient.invalidateQueries({ queryKey: devcontainerKeys.list(agentId) });
	};
	followers.set(agentId, {
		refs: 1,
		handle: watchAgentDevcontainers(agentId, {
			onDevcontainer: invalidate,
			onStatus: (status) => {
				// A route that degraded permanently must hand over to polling
				// immediately, even when nothing else demands a refetch.
				if (status === 'polling') invalidate();
			},
		}),
	});
}

/** Drop one panel's interest; the watch closes when the last ref goes. */
export function releaseAgentDevcontainers(agentId: string): void {
	const follower = followers.get(agentId);
	if (!follower) return;
	follower.refs -= 1;
	if (follower.refs > 0) return;
	followers.delete(agentId);
	follower.handle.close();
}

/** Watch status for `agentId`, or `idle` when nothing follows it. */
export function agentDevcontainersFollowStatus(agentId: string | null | undefined): StreamStatus {
	if (!agentId) return 'idle';
	return followers.get(agentId)?.handle.status() ?? 'idle';
}

/**
 * `GET /agents/{id}/devcontainers`: children of one parent agent, container
 * view. Poll fast while any container transition is in flight, lean on the
 * watch (or a slow net) otherwise, and settle when everything is stable and
 * unwatched (controller transitions arrive via the watch meanwhile).
 */
export const agentDevcontainersQueryOptions = (agentId: string | undefined) =>
	queryOptions({
		queryKey: devcontainerKeys.list(agentId ?? ''),
		queryFn: () => listAgentDevcontainers(agentId ?? ''),
		enabled: Boolean(agentId),
		staleTime: 10_000,
		refetchInterval: (query) => {
			const inFlight = (query.state.data ?? []).some((row) =>
				isDevcontainerStatusInFlight(row.status)
			);
			if (agentDevcontainersFollowStatus(agentId) === 'live') return inFlight ? 5_000 : 30_000;
			return inFlight ? 5_000 : false;
		},
		retry: 0,
	});

/**
 * `POST /agents/{agentId}/devcontainers/{id}/recreate`: in-place rebuild,
 * answers the row in status `starting`. Errors worth surfacing inline: 403
 * without workspace update, 404 unknown child, and the 503 `LDC01` daemon
 * refusal naming the socket path.
 */
export const recreateDevcontainerMutationOptions = (): CreateMutationOptions<
	Devcontainer,
	Error,
	{ agentId: string; id: string }
> => ({
	mutationKey: [...devcontainerKeys.all, 'recreate'] as const,
	mutationFn: ({ agentId, id }) => recreateDevcontainer(agentId, id),
});

/**
 * `DELETE /agents/{agentId}/devcontainers/{id}` (204): stop-first child
 * delete. Same refusal matrix as recreate; it stays the manual escape hatch
 * while the daemon is down (spec 38 section 16).
 */
export const deleteDevcontainerMutationOptions = (): CreateMutationOptions<
	void,
	Error,
	{ agentId: string; id: string }
> => ({
	mutationKey: [...devcontainerKeys.all, 'delete'] as const,
	mutationFn: ({ agentId, id }) => deleteDevcontainer(agentId, id),
});
