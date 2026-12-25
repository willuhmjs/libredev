import { queryOptions } from '@tanstack/svelte-query';
import { getExternalAuthStatus, listExternalAuth, templateExternalAuth } from '../external-auth';

export const externalAuthKeys = {
	all: ['external-auth'] as const,
	list: () => [...externalAuthKeys.all, 'list'] as const,
	status: (providerId: string) => [...externalAuthKeys.all, 'status', providerId] as const,
	template: (versionId: string) => [...externalAuthKeys.all, 'template', versionId] as const,
};

export const externalAuthListQueryOptions = () =>
	queryOptions({
		queryKey: externalAuthKeys.list(),
		queryFn: listExternalAuth,
		retry: 0,
	});

export const externalAuthStatusQueryOptions = (providerId: string) =>
	queryOptions({
		queryKey: externalAuthKeys.status(providerId),
		queryFn: () => getExternalAuthStatus(providerId),
		enabled: providerId.length > 0,
		staleTime: 30_000,
		retry: 0,
	});

/**
 * Status read used to render the app-installation view. The endpoint is the
 * per-provider status route (installations ride the status DTO); `enabled`
 * lets callers gate the fetch on providers that actually model
 * installations, and the shared query key keeps it consistent with the
 * plain status read.
 */
export const externalAuthInstallationsQueryOptions = (providerId: string, enabled: boolean) =>
	queryOptions({
		queryKey: externalAuthKeys.status(providerId),
		queryFn: () => getExternalAuthStatus(providerId),
		enabled: enabled && providerId.length > 0,
		staleTime: 30_000,
		retry: 0,
	});

/**
 * Requirement status for one exact immutable template version. Polling is
 * opt-in and bounded by the creation panel; the key never accepts an owner,
 * because this endpoint always projects the session user's own links.
 */
export const templateExternalAuthQueryOptions = (
	versionId: string,
	enabled = true,
	refetchInterval: number | false = false
) =>
	queryOptions({
		queryKey: externalAuthKeys.template(versionId),
		queryFn: () => templateExternalAuth(versionId),
		enabled: enabled && versionId.length > 0,
		staleTime: 30_000,
		refetchInterval,
		retry: 0,
	});
