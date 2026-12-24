import { queryOptions, type CreateMutationOptions, type QueryClient } from '@tanstack/svelte-query';
import {
	deletePortShare,
	getListeningPorts,
	listPortShares,
	upsertPortShare,
	watchListeningPorts,
	type ListeningPortsReport,
	type PortShare,
	type PortShareInput,
} from '../ports';
import type { StreamHandle, StreamStatus } from '../stream';

export const portsKeys = {
	all: ['ports'] as const,
	listening: (agentId: string) => [...portsKeys.all, 'listening', agentId] as const,
};

export const PORTS_FALLBACK_POLL_MS = 15_000;
export const PORTS_LIVE_SAFETY_POLL_MS = 60_000;

interface Follower {
	handle: StreamHandle | null;
	/** Refcount so several panels on one page share one watch per agent. */
	refs: number;
	listeners: Set<(status: StreamStatus) => void>;
}

const followers = new Map<string, Follower>();

/**
 * Follow one agent's authorized SSE watch. Full snapshots update the query
 * cache directly; resyncs and every transport-state transition invalidate the
 * JSON read so the refetch interval is recalculated for the new state.
 */
export function followListeningPorts(agentId: string, queryClient: QueryClient): void {
	const existing = followers.get(agentId);
	if (existing) {
		existing.refs += 1;
		return;
	}
	const key = portsKeys.listening(agentId);
	const refresh = () => {
		void queryClient.invalidateQueries({ queryKey: key });
	};
	const follower: Follower = { refs: 1, listeners: new Set(), handle: null };
	follower.handle = watchListeningPorts(agentId, {
		onReport: (report: ListeningPortsReport) => {
			queryClient.setQueryData(key, report);
		},
		onResync: refresh,
		onStatus: (status) => {
			refresh();
			for (const listener of follower.listeners) listener(status);
		},
	});
	followers.set(agentId, follower);
}

/** Drop one panel's interest; the watch closes after the last ref goes. */
export function releaseListeningPorts(agentId: string): void {
	const follower = followers.get(agentId);
	if (!follower) return;
	follower.refs -= 1;
	if (follower.refs > 0) return;
	followers.delete(agentId);
	for (const listener of follower.listeners) listener('idle');
	follower.handle?.close();
}

/** Subscribe to transport changes for one followed agent. */
export function subscribeListeningPortsStatus(
	agentId: string,
	listener: (status: StreamStatus) => void
): () => void {
	const follower = followers.get(agentId);
	if (!follower) {
		listener('idle');
		return () => undefined;
	}
	follower.listeners.add(listener);
	listener(follower.handle?.status() ?? 'idle');
	return () => {
		follower.listeners.delete(listener);
	};
}

/** Stream status for an agent, or `idle` when nothing follows it. */
export function listeningPortsFollowStatus(agentId: string | null | undefined): StreamStatus {
	if (!agentId) return 'idle';
	return followers.get(agentId)?.handle?.status() ?? 'idle';
}

/**
 * The JSON read is the initial baseline and the fallback for an unmounted,
 * refused, or reconnecting stream. A live watch gets only a slow safety-net
 * poll; it is no longer a 15-second polling-only experience.
 */
export const listeningPortsQueryOptions = (agentId: string | undefined) =>
	queryOptions({
		queryKey: portsKeys.listening(agentId ?? ''),
		queryFn: () => getListeningPorts(agentId ?? ''),
		enabled: Boolean(agentId),
		staleTime: 10_000,
		refetchInterval: () =>
			agentId && listeningPortsFollowStatus(agentId) === 'live'
				? PORTS_LIVE_SAFETY_POLL_MS
				: PORTS_FALLBACK_POLL_MS,
		retry: 0,
	});

/**
 * Port shares are edited from this panel (create/update/revoke), so unlike
 * the read-only listening scan they get their own key family and mutation
 * invalidation instead of polling.
 */
export const portSharesKeys = {
	all: ['port-shares'] as const,
	workspace: (workspaceId: string) => [...portSharesKeys.all, 'workspace', workspaceId] as const,
};

/**
 * `GET /workspaces/{ws}/port-shares` as a query. No polling: every write
 * path invalidates this key. A 403 here means the caller lacks workspace
 * `read` (or the view is not theirs); that renders as a permission state.
 */
export const portSharesQueryOptions = (workspaceId: string | undefined) =>
	queryOptions({
		queryKey: portSharesKeys.workspace(workspaceId ?? ''),
		queryFn: () => listPortShares(workspaceId ?? ''),
		enabled: Boolean(workspaceId),
		staleTime: 10_000,
		retry: 0,
	});

/**
 * `POST /workspaces/{ws}/port-shares` — creates or replaces one share (the
 * mutation is POST, not PUT). The fresh row arrives in the `201` answer, but
 * the canonical list order is server-owned, so `onSuccess` invalidates the
 * list rather than splicing the row in.
 */
export const upsertPortShareMutationOptions = (
	workspaceId: string | undefined,
	queryClient: QueryClient
): CreateMutationOptions<PortShare, Error, PortShareInput> => ({
	mutationKey: [...portSharesKeys.all, 'upsert', workspaceId ?? ''] as const,
	mutationFn: (input) => {
		if (!workspaceId) throw new Error('Missing workspace id');
		return upsertPortShare(workspaceId, input);
	},
	onSuccess: () => {
		if (!workspaceId) return;
		void queryClient.invalidateQueries({ queryKey: portSharesKeys.workspace(workspaceId) });
	},
});

/**
 * `DELETE /workspaces/{ws}/port-shares/{agent}/{port}` — revokes one share.
 * A `404` means the share was already gone (a racing revoke or a template
 * cap reduction); the list may have drifted either way, so the invalidation
 * runs on `onSettled`, not just on success, and settles the list either way.
 */
export const deletePortShareMutationOptions = (
	workspaceId: string | undefined,
	queryClient: QueryClient
): CreateMutationOptions<PortShare, Error, { agentName: string; port: number }> => ({
	mutationKey: [...portSharesKeys.all, 'delete', workspaceId ?? ''] as const,
	mutationFn: ({ agentName, port }) => {
		if (!workspaceId) throw new Error('Missing workspace id');
		return deletePortShare(workspaceId, agentName, port);
	},
	onSettled: () => {
		if (!workspaceId) return;
		void queryClient.invalidateQueries({ queryKey: portSharesKeys.workspace(workspaceId) });
	},
});
