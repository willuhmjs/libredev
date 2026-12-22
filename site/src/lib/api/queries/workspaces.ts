import { queryOptions, type CreateMutationOptions, type QueryClient } from '@tanstack/svelte-query';
import {
	createBuild,
	findPreviousWorkspaceBuild,
	findWorkspaceBuild,
	getBuild,
	listBuilds,
	type BuildView,
	type CreateBuildRequest,
} from '../builds';
import { openEventStream, type StreamHandle, type StreamStatus } from '../stream';
import {
	createWorkspace,
	deleteWorkspace,
	findWorkspaceByName,
	getWorkspace,
	listWorkspaces,
	type WorkspaceView,
} from '../workspaces';
import type { CreateWorkspaceRequest } from '../types.gen';
import { isWorkspaceStatusActive } from '../../status';
import { parseWorkspaceSegment } from '../../urls';

export const workspaceKeys = {
	all: ['workspaces'] as const,
	list: () => [...workspaceKeys.all, 'list'] as const,
	byId: (id: string) => [...workspaceKeys.all, 'by-id', id] as const,
	byName: (owner: string, name: string) => [...workspaceKeys.all, 'by-name', owner, name] as const,
	builds: (id: string) => [...workspaceKeys.all, 'builds', id] as const,
	build: (id: string) => [...workspaceKeys.all, 'build', id] as const,
};

// ---------------------------------------------------------------------------
// Realtime follow (spec 21 sections 2.1-2.2; lane R5.3-SITE)
// ---------------------------------------------------------------------------

/**
 * Follow state for the single workspace whose event stream the app keeps
 * open. Spec 21 section 2.2 mounts only per-workspace streams (the
 * `workspace_updates:all` topic has no v1 client route), so the dashboard
 * list keeps polling by design and the detail page streams.
 */
let followHandle: StreamHandle | null = null;
let followId: string | null = null;

/**
 * Follow `workspaceId`'s `GET /workspaces/{id}/events` stream (or stop when
 * null). Every frame is a wake: spec 21 section 2.1 rule 1 says "wakes
 * carry no data; watchers refetch", so frames invalidate all workspace
 * queries instead of patching the cache. Feature detection lives in
 * `openEventStream`: when the route is not mounted (the committed server
 * before the realtime lane merges) the stream silently degrades to
 * `polling` and the refetch intervals below remain the source of truth.
 */
export function followWorkspace(workspaceId: string | null, queryClient: QueryClient): void {
	if (followId === workspaceId && (workspaceId === null || followHandle)) return;
	followHandle?.close();
	followHandle = null;
	followId = workspaceId;
	if (!workspaceId) return;
	const invalidate = () => {
		void queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
	};
	followHandle = openEventStream({
		path: `/workspaces/${encodeURIComponent(workspaceId)}/events`,
		persistCursor: true,
		onFrame: invalidate,
		onResync: invalidate,
	});
}

/**
 * The workspace whose stream is currently followed (its id), or null.
 * Readers must re-evaluate on a realtime publish to stay fresh.
 */
export function followedWorkspaceId(): string | null {
	return followHandle ? followId : null;
}

/** Stream status for `workspaceId`, or `idle` when it is not followed. */
export function workspaceFollowStatus(workspaceId: string | null | undefined): StreamStatus {
	if (!workspaceId || followId !== workspaceId || !followHandle) return 'idle';
	return followHandle.status();
}

/**
 * Poll cadence for one workspace surface: while its stream is live, poll
 * only as the safety net against lost publishes (spec 21 section 2.6's
 * backup-poll principle); otherwise fall back to the historical 5 s while a
 * build is in flight and no interval when settled.
 */
function refetchIntervalFor(
	workspaceId: string | null | undefined,
	status: string | undefined
): number | false {
	if (workspaceFollowStatus(workspaceId) === 'live') return 30_000;
	return status && isWorkspaceStatusActive(status) ? 5_000 : false;
}

/**
 * `GET /workspaces` answers a spec-16 cursor page of the caller's own
 * workspaces; the dashboard consumes the first page (server default limit
 * 50) and flattens `items`. Poll at 5 s while any workspace has an in-flight
 * build (spec 12), else settle to 30 s.
 */
export const workspacesQueryOptions = () =>
	queryOptions({
		queryKey: workspaceKeys.list(),
		queryFn: async () => (await listWorkspaces()).items,
		refetchInterval: (query) =>
			(query.state.data ?? []).some((workspace) => isWorkspaceStatusActive(workspace.status))
				? 5_000
				: 30_000,
		retry: 0,
	});

export const workspaceQueryOptions = (workspaceId: string | undefined) =>
	queryOptions({
		queryKey: workspaceKeys.byId(workspaceId ?? ''),
		queryFn: () => getWorkspace(workspaceId ?? ''),
		enabled: Boolean(workspaceId),
		refetchInterval: (query) =>
			refetchIntervalFor(workspaceId ?? query.state.data?.id, query.state.data?.status),
		retry: 0,
	});

/** Resolve a canonical owner/name address; `@me` callers pass the resolved name. */
export const workspaceByNameQueryOptions = (owner: string, nameSegment: string, enabled = true) => {
	const { name } = parseWorkspaceSegment(nameSegment);
	return queryOptions({
		queryKey: workspaceKeys.byName(owner, name),
		queryFn: () => findWorkspaceByName(owner, name),
		enabled: enabled && Boolean(owner && name),
		refetchInterval: (query) => refetchIntervalFor(query.state.data?.id, query.state.data?.status),
		retry: 0,
	});
};

/** `GET /workspaces/{id}/builds`: newest-first array. */
export const workspaceBuildsQueryOptions = (workspaceId: string | undefined) =>
	queryOptions({
		queryKey: workspaceKeys.builds(workspaceId ?? ''),
		queryFn: () => listBuilds(workspaceId ?? ''),
		enabled: Boolean(workspaceId),
		retry: 0,
	});

/** The list endpoint has no by-number route; walk the (uncursored) array. */
export const workspaceBuildByNumQueryOptions = (
	workspaceId: string | undefined,
	buildNum: number
) =>
	queryOptions({
		queryKey: [...workspaceKeys.builds(workspaceId ?? ''), 'num', buildNum] as const,
		queryFn: (): Promise<BuildView> => {
			if (!workspaceId) return Promise.reject(new Error('Missing workspace id'));
			return findWorkspaceBuild(workspaceId, buildNum);
		},
		enabled: Boolean(workspaceId) && Number.isInteger(buildNum) && buildNum > 0,
		retry: 0,
	});

export const previousWorkspaceBuildQueryOptions = (
	workspaceId: string | undefined,
	buildNum: number
) =>
	queryOptions({
		queryKey: [...workspaceKeys.builds(workspaceId ?? ''), 'previous', buildNum] as const,
		queryFn: (): Promise<BuildView | null> => {
			if (!workspaceId) return Promise.resolve(null);
			return findPreviousWorkspaceBuild(workspaceId, buildNum);
		},
		enabled: Boolean(workspaceId) && Number.isInteger(buildNum) && buildNum > 0,
		retry: 0,
	});

export const buildQueryOptions = (buildId: string | undefined) =>
	queryOptions({
		queryKey: workspaceKeys.build(buildId ?? ''),
		queryFn: () => getBuild(buildId ?? ''),
		enabled: Boolean(buildId),
		retry: 0,
	});

/**
 * `POST /workspaces`. Errors worth surfacing inline: 400 validation (name
 * pattern, negative TTL), 409 duplicate name, and 409 "Template version ...
 * is not ready".
 */
export const createWorkspaceMutationOptions = (): CreateMutationOptions<
	WorkspaceView,
	Error,
	CreateWorkspaceRequest
> => ({
	mutationKey: [...workspaceKeys.all, 'create'] as const,
	mutationFn: (input) => createWorkspace(input),
});

/**
 * `POST /workspaces/{id}/builds` (start/stop/delete). The API enforces only
 * the active-build guard: a 409 `A workspace build is already active.` must
 * render inline, not as a crash.
 */
export const workspaceBuildMutationOptions = (
	workspaceId: string | undefined
): CreateMutationOptions<BuildView, Error, CreateBuildRequest> => ({
	mutationKey: [...workspaceKeys.all, 'enqueue-build', workspaceId ?? ''] as const,
	mutationFn: (input) => {
		if (!workspaceId) throw new Error('Missing workspace id');
		return createBuild(workspaceId, input);
	},
});

/** `DELETE /workspaces/{id}`; 409 while a build is active or deleting. */
export const deleteWorkspaceMutationOptions = (): CreateMutationOptions<
	void,
	Error,
	{ workspaceId: string; orphan?: boolean }
> => ({
	mutationKey: [...workspaceKeys.all, 'delete'] as const,
	mutationFn: ({ workspaceId, orphan }) => deleteWorkspace(workspaceId, { orphan }),
});
