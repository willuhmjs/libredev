import { queryOptions, type CreateMutationOptions, type QueryClient } from '@tanstack/svelte-query';
import {
	createBuild,
	findPreviousWorkspaceBuild,
	findWorkspaceBuild,
	getBuild,
	getBuildParameters,
	listBuilds,
	type BuildView,
	type CreateBuildRequest,
} from '../builds';
import { openEventStream, type StreamHandle, type StreamStatus } from '../stream';
import {
	availableWorkspaceOwners,
	createWorkspace,
	createWorkspaceForUser,
	deleteWorkspace,
	extendWorkspace,
	favoriteWorkspace,
	findWorkspaceByName,
	getAutostartPreflight,
	getWorkspace,
	getUserDefaultSchedule,
	getUserQuietHours,
	getWorkspaceScheduling,
	listAllWorkspaces,
	listWorkspaces,
	setWorkspaceDormancy,
	unfavoriteWorkspace,
	updateUserDefaultSchedule,
	updateUserQuietHours,
	updateWorkspace,
	updateWorkspaceScheduling,
	type UpdateUserDefaultScheduleRequest,
	type UpdateWorkspaceRequest,
	type UpdateWorkspaceSchedulingRequest,
	type WorkspaceSchedulingView,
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
	scheduling: (id: string) => [...workspaceKeys.all, 'scheduling', id] as const,
	builds: (id: string) => [...workspaceKeys.all, 'builds', id] as const,
	build: (id: string) => [...workspaceKeys.all, 'build', id] as const,
	buildParameters: (id: string) => [...workspaceKeys.all, 'build-parameters', id] as const,
	autostartPreflight: (id: string) => [...workspaceKeys.byId(id), 'autostart-preflight'] as const,
};

/** Refresh list, detail, name-resolution, scheduling, and build caches after a workspace write. */
export function invalidateWorkspaceQueries(queryClient: QueryClient): Promise<void> {
	return queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
}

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

// ---------------------------------------------------------------------------
// Agent-connection watch follow (lane: agent-connection-watch)
// ---------------------------------------------------------------------------

/**
 * Follow state for the workspace whose agent-connection stream
 * (`GET /workspaces/{id}/agent-events`) the app keeps open: per-agent
 * hello/heartbeat/close/lease-expiry facts. Followed alongside the
 * build/status stream with the same single-workspace scope.
 */
let agentFollowHandle: StreamHandle | null = null;
let agentFollowId: string | null = null;

/**
 * Follow `workspaceId`'s agent-connection stream (or stop when null).
 * Every frame is a wake for the agent projection (spec 21 section 2.1
 * rule 1): frames invalidate the workspace query family — the by-id /
 * by-name views and the build detail that embeds each agent's connection
 * state — instead of patching the cache. The cursor is deliberately not
 * persisted: the stream's resume contract replays every watched agent's
 * current state on any reconnect, so a stored observation id buys nothing
 * across a reload. Like the build stream, `openEventStream` feature-
 * detects an unmounted route and degrades to `polling`, so this is a
 * no-op against servers that predate the watch lane.
 */
export function followWorkspaceAgentEvents(
	workspaceId: string | null,
	queryClient: QueryClient
): void {
	if (agentFollowId === workspaceId && (workspaceId === null || agentFollowHandle)) return;
	agentFollowHandle?.close();
	agentFollowHandle = null;
	agentFollowId = workspaceId;
	if (!workspaceId) return;
	const invalidate = () => {
		void queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
	};
	agentFollowHandle = openEventStream({
		path: `/workspaces/${encodeURIComponent(workspaceId)}/agent-events`,
		persistCursor: false,
		onFrame: invalidate,
		onResync: invalidate,
	});
}

/** Stream status for the agent watch of `workspaceId`, or `idle`. */
export function workspaceAgentEventsFollowStatus(
	workspaceId: string | null | undefined
): StreamStatus {
	if (!workspaceId || agentFollowId !== workspaceId || !agentFollowHandle) return 'idle';
	return agentFollowHandle.status();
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
 * `GET /workspaces`: one cursor page of the caller's own workspaces
 * with latest builds; the dashboard consumes the first page (server default
 * limit 50) and flattens `items`. `favorites: true` narrows the page to
 * starred rows (the server-side filter, not a client-side projection).
 * Poll at 5 s while any workspace has an in-flight build (spec 12), else
 * settle to 30 s.
 */
export const workspacesQueryOptions = (options: { favorites?: boolean } = {}) =>
	queryOptions({
		queryKey: [...workspaceKeys.list(), 'favorites', options.favorites === true] as const,
		queryFn: async () => (await listWorkspaces({ favorites: options.favorites })).items,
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

/**
 * Every live workspace the caller owns, all cursor pages. The default
 * schedule page's bulk-scope selector needs the complete set: a first-page
 * selector could present "no exclusions" while unlisted workspaces silently
 * receive the bulk update. Owned workspaces change rarely and the schedule
 * write invalidates the whole workspace family, so this caches briefly and
 * never polls.
 */
export const allWorkspacesQueryOptions = () =>
	queryOptions({
		queryKey: [...workspaceKeys.list(), 'all', 'owner', 'me'] as const,
		queryFn: () => listAllWorkspaces({ owner: 'me' }),
		staleTime: 30_000,
		retry: 0,
	});

/** `GET /workspaces/{id}/scheduling`, including caller-specific RBAC policy. */
export const workspaceSchedulingQueryOptions = (workspaceId: string | undefined) =>
	queryOptions({
		queryKey: workspaceKeys.scheduling(workspaceId ?? ''),
		queryFn: () => getWorkspaceScheduling(workspaceId ?? ''),
		enabled: Boolean(workspaceId),
		retry: 0,
	});

/**
 * `GET /workspaces/{id}/autostart-preflight`: the server's read-only
 * prediction of the next autostart (version choice plus parameter
 * enforcement outcome). The key hangs under `byId`, so every workspace-write
 * invalidation (build enqueues, policy edits) refreshes it; `enabled` lets
 * callers skip the request for policies the server does not evaluate
 * (anything but `automatic_updates=always`). It never polls: the prediction
 * only changes when a build or a template version lands, and both paths
 * invalidate.
 */
export const autostartPreflightQueryOptions = (
	workspaceId: string | undefined,
	enabled = true
) =>
	queryOptions({
		queryKey: workspaceKeys.autostartPreflight(workspaceId ?? ''),
		queryFn: () => getAutostartPreflight(workspaceId ?? ''),
		enabled: Boolean(workspaceId) && enabled,
		staleTime: 30_000,
		retry: 0,
	});

/** Resolve a canonical owner/name address; `@me` callers pass the resolved name. */
export const userDefaultScheduleQueryOptions = (user = 'me') =>
	queryOptions({
		queryKey: [...workspaceKeys.all, 'user-default-schedule', user] as const,
		queryFn: () => getUserDefaultSchedule(user),
		retry: 0,
	});

/**
 * `PUT /users/{user}/workspace-schedule` in ONE request. The server sparse-
 * merges the document, applies a bulk-enabled default to the user's existing
 * workspaces, and commits or rolls everything back atomically; callers must
 * never fan this out per workspace. The response is the complete post-merge
 * document, so a partial submit still answers with the preserved bulk scope
 * and exclusions.
 */
export const updateUserDefaultScheduleMutationOptions = (user = 'me') => ({
	mutationKey: [...workspaceKeys.all, 'update-user-default-schedule', user] as const,
	mutationFn: (input: UpdateUserDefaultScheduleRequest) => updateUserDefaultSchedule(user, input),
});

export const userQuietHoursQueryOptions = (user = 'me') =>
	queryOptions({
		queryKey: [...workspaceKeys.all, 'user-quiet-hours', user] as const,
		queryFn: () => getUserQuietHours(user),
		retry: 0,
	});

export const updateUserQuietHoursMutationOptions = (user = 'me') => ({
	mutationKey: [...workspaceKeys.all, 'update-user-quiet-hours', user] as const,
	mutationFn: (schedule: string) => updateUserQuietHours(user, schedule),
});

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

/**
 * Resolve a build number through the workspace list, then fetch its detail.
 * List views are bare build rows; only `GET /builds/{id}` projects resources
 * and their agents for the build-detail page.
 */
export const workspaceBuildByNumQueryOptions = (
	workspaceId: string | undefined,
	buildNum: number
) =>
	queryOptions({
		queryKey: [...workspaceKeys.builds(workspaceId ?? ''), 'num', buildNum] as const,
		queryFn: async (): Promise<BuildView> => {
			if (!workspaceId) throw new Error('Missing workspace id');
			const summary = await findWorkspaceBuild(workspaceId, buildNum);
			return getBuild(summary.id);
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

/** `GET /builds/{id}/parameters`, gated on the selected latest build. */
export const buildParametersQueryOptions = (buildId: string | undefined) =>
	queryOptions({
		queryKey: workspaceKeys.buildParameters(buildId ?? ''),
		queryFn: () => getBuildParameters(buildId ?? ''),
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
 * `POST /users/{user}/workspaces`: the delegated create. The variable is the
 * pair `(target owner, ordinary create document)`; the response view already
 * names the owner, so cache invalidation is identical to self-service
 * create. Expect 403 (missing delegated grant or user-read) and 404 (target
 * outside the template's organization) inline in the creation form.
 */
export const createWorkspaceForUserMutationOptions = (): CreateMutationOptions<
	WorkspaceView,
	Error,
	{ user: string; input: CreateWorkspaceRequest }
> => ({
	mutationKey: [...workspaceKeys.all, 'create-for-user'] as const,
	mutationFn: ({ user, input }) => createWorkspaceForUser(user, input),
});

/**
 * `GET /templates/{template}/available-owners`: the target-owner options for
 * a delegated create. Only fetched once the form knows its template; a 403
 * (caller cannot read users in that organization) simply leaves the owner
 * picker hidden, so failures are not retried.
 */
export const availableWorkspaceOwnersQueryOptions = (templateId: string | undefined) =>
	queryOptions({
		queryKey: [...workspaceKeys.all, 'available-owners', templateId ?? ''] as const,
		queryFn: () => availableWorkspaceOwners(templateId ?? ''),
		enabled: Boolean(templateId),
		staleTime: 60_000,
		retry: 0,
	});

/** `PATCH /workspaces/{id}`; rename and other merge updates render API errors inline. */
export const updateWorkspaceMutationOptions = (
	workspaceId: string | undefined
): CreateMutationOptions<WorkspaceView, Error, UpdateWorkspaceRequest> => ({
	mutationKey: [...workspaceKeys.all, 'update', workspaceId ?? ''] as const,
	mutationFn: (input) => {
		if (!workspaceId) throw new Error('Missing workspace id');
		return updateWorkspace(workspaceId, input);
	},
});

/** `PUT /workspaces/{id}/scheduling`; validation and RBAC errors render inline. */
export const updateWorkspaceSchedulingMutationOptions = (
	workspaceId: string | undefined
): CreateMutationOptions<WorkspaceSchedulingView, Error, UpdateWorkspaceSchedulingRequest> => ({
	mutationKey: [...workspaceKeys.all, 'update-scheduling', workspaceId ?? ''] as const,
	mutationFn: (input) => {
		if (!workspaceId) throw new Error('Missing workspace id');
		return updateWorkspaceScheduling(workspaceId, input);
	},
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

/** Mark or clear dormancy; a 304 is a successful idempotent no-op. */
export const setWorkspaceDormancyMutationOptions = (
	workspaceId: string | undefined
): CreateMutationOptions<WorkspaceView | null, Error, boolean> => ({
	mutationKey: [...workspaceKeys.all, 'dormancy', workspaceId ?? ''] as const,
	mutationFn: (dormant) => {
		if (!workspaceId) throw new Error('Missing workspace id');
		return setWorkspaceDormancy(workspaceId, dormant);
	},
});

/**
 * `PUT`/`DELETE /workspaces/{id}/favorite` (star toggle). The server
 * enforces the update grant per call (403 readable-but-ungranted, 404
 * invisible); failures propagate to the mutation state, never silently.
 */
export const setWorkspaceFavoriteMutationOptions = (
	workspaceId: string | undefined
): CreateMutationOptions<void, Error, boolean> => ({
	mutationKey: [...workspaceKeys.all, 'favorite', workspaceId ?? ''] as const,
	mutationFn: (favorite) => {
		if (!workspaceId) throw new Error('Missing workspace id');
		return favorite ? favoriteWorkspace(workspaceId) : unfavoriteWorkspace(workspaceId);
	},
});

/**
 * `POST /workspaces/{id}/extend` with a validated duration in milliseconds.
 * Server-side validation (1 minute..30 days, must stay under the max
 * deadline, running workspace only) answers 400/409 and renders inline.
 */
export const extendWorkspaceMutationOptions = (
	workspaceId: string | undefined
): CreateMutationOptions<WorkspaceView, Error, number> => ({
	mutationKey: [...workspaceKeys.all, 'extend', workspaceId ?? ''] as const,
	mutationFn: (durationMs) => {
		if (!workspaceId) throw new Error('Missing workspace id');
		return extendWorkspace(workspaceId, durationMs);
	},
});
