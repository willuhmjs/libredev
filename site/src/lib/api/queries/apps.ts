import { queryOptions, type CreateMutationOptions, type QueryClient } from '@tanstack/svelte-query';
import {
	createApp,
	deleteApp,
	getApp,
	listApps,
	updateApp,
	type AppResponse,
	type RegisterBody,
	type UpdateBody,
} from '../apps';
import { workspaceKeys } from './workspaces';

/** Query keys for the agent-scoped app management routes. */
export const appKeys = {
	all: ['workspace-apps'] as const,
	list: (agentId: string) => [...appKeys.all, 'list', agentId] as const,
	detail: (agentId: string, slug: string) =>
		[...appKeys.all, 'detail', agentId, slug] as const,
};

/**
 * Refresh both the management routes and the workspace projection used by
 * the existing launch/embed tiles. The latter is important: a PATCH must not
 * leave the iframe page reading a stale app row from the latest build.
 */
export async function invalidateAppQueries(queryClient: QueryClient): Promise<void> {
	await Promise.all([
		queryClient.invalidateQueries({ queryKey: appKeys.all }),
		queryClient.invalidateQueries({ queryKey: workspaceKeys.all }),
	]);
}

/** `GET /agents/{agent_id}/apps`; disabled until an agent id is available. */
export const appsQueryOptions = (agentId: string | undefined, enabled = true) =>
	queryOptions({
		queryKey: appKeys.list(agentId ?? ''),
		queryFn: () => listApps(agentId ?? ''),
		enabled: enabled && Boolean(agentId),
		retry: 0,
	});

/** `GET /agents/{agent_id}/apps/{slug}`; the detail route is RBAC-read gated. */
export const appQueryOptions = (
	agentId: string | undefined,
	slug: string | undefined,
	enabled = true
) =>
	queryOptions({
		queryKey: appKeys.detail(agentId ?? '', slug ?? ''),
		queryFn: () => getApp(agentId ?? '', slug ?? ''),
		enabled: enabled && Boolean(agentId && slug),
		retry: 0,
	});

/** `POST /agents/{agent_id}/apps`; sharing is intentionally not accepted here. */
export const createAppMutationOptions = (
	agentId: string | undefined,
	queryClient?: QueryClient
): CreateMutationOptions<AppResponse, Error, RegisterBody> => ({
	mutationKey: [...appKeys.all, 'create', agentId ?? ''] as const,
	mutationFn: (input) => {
		if (!agentId) throw new Error('Missing agent id');
		return createApp(agentId, input);
	},
	onSuccess: () => {
		if (queryClient) void invalidateAppQueries(queryClient);
	},
});

/** `PATCH /agents/{agent_id}/apps/{slug}` with the exact update mirror. */
export const updateAppMutationOptions = (
	agentId: string | undefined,
	slug: string | undefined,
	queryClient?: QueryClient
): CreateMutationOptions<AppResponse, Error, UpdateBody> => ({
	mutationKey: [...appKeys.all, 'update', agentId ?? '', slug ?? ''] as const,
	mutationFn: (input) => {
		if (!agentId) throw new Error('Missing agent id');
		if (!slug) throw new Error('Missing app slug');
		return updateApp(agentId, slug, input);
	},
	onSuccess: () => {
		if (queryClient) void invalidateAppQueries(queryClient);
	},
});

/** `DELETE /agents/{agent_id}/apps/{slug}`; confirmation belongs to the UI. */
export const deleteAppMutationOptions = (
	agentId: string | undefined,
	slug: string | undefined,
	queryClient?: QueryClient
): CreateMutationOptions<void, Error, void> => ({
	mutationKey: [...appKeys.all, 'delete', agentId ?? '', slug ?? ''] as const,
	mutationFn: () => {
		if (!agentId) throw new Error('Missing agent id');
		if (!slug) throw new Error('Missing app slug');
		return deleteApp(agentId, slug);
	},
	onSuccess: () => {
		if (queryClient) void invalidateAppQueries(queryClient);
	},
});

export type { AppResponse, RegisterBody, UpdateBody };
