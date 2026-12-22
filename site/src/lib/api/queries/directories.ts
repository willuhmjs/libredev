import { queryOptions, type CreateMutationOptions } from '@tanstack/svelte-query';
import { ApiError, api } from '../client';
import { listItems } from '../list';
import { getAuditLogs, type AuditLogFilter } from '../audit';
import { listOrganizationGroups, listQuotaPolicies } from '../directories';
import { listInbox } from '../notifications';
import { createToken, deleteToken } from '../tokens';
import type {
	CreateTokenRequest,
	CreatedToken,
	InsightsSummary,
	Provisioner,
	ProvisionerKey,
	Token,
	User,
	UserAppearance,
} from '../types.gen';

export const usersQueryOptions = (filter?: { q?: string; status?: string }) =>
	queryOptions({
		queryKey: ['users', filter ?? {}] as const,
		queryFn: () => listItems<User>('/users', { q: filter?.q, status: filter?.status, limit: 50 }),
		retry: 0,
	});

/**
 * `GET /organizations/{org}/groups` answers the `{ groups }` envelope with the
 * delivered `GroupResponse` rows (`members_count`, `quota_allowance_ms`); it
 * is uncursored, so no `after` parameter is sent.
 */
export const groupsQueryOptions = (organizationId: string | undefined) =>
	queryOptions({
		queryKey: ['groups', organizationId ?? ''] as const,
		queryFn: () => listOrganizationGroups(organizationId ?? ''),
		enabled: Boolean(organizationId),
		retry: 0,
	});

/**
 * `GET /organizations/{org}/quotas`: plain array of explicit per-owner
 * policies, every value in uptime milliseconds (C04). Rows are addressed by
 * `owner_id`; they have no client-visible id.
 */
export const quotasQueryOptions = (organizationId: string | undefined) =>
	queryOptions({
		queryKey: ['quotas', organizationId ?? ''] as const,
		queryFn: () => listQuotaPolicies(organizationId ?? ''),
		enabled: Boolean(organizationId),
		retry: 0,
	});

export const auditLogsQueryOptions = (filter: AuditLogFilter = {}) =>
	queryOptions({
		queryKey: ['audit', filter] as const,
		queryFn: async () => (await getAuditLogs(filter)).items,
		retry: 0,
	});

export const provisionersQueryOptions = () =>
	queryOptions({
		queryKey: ['provisioners'] as const,
		queryFn: () => listItems<Provisioner>('/provisioners'),
		refetchInterval: 10_000,
		retry: 0,
	});

export const provisionerKeysQueryOptions = () =>
	queryOptions({
		queryKey: ['provisioner-keys'] as const,
		queryFn: () => listItems<ProvisionerKey>('/provisioners/keys'),
		retry: 0,
	});

export const tokensQueryOptions = () =>
	queryOptions({
		queryKey: ['tokens'] as const,
		queryFn: () => listItems<Token>('/users/me/tokens'),
		retry: 0,
	});

export const createTokenMutationOptions = (): CreateMutationOptions<
	CreatedToken,
	ApiError,
	CreateTokenRequest
> => ({
	mutationKey: ['tokens', 'create'] as const,
	mutationFn: (input) => createToken(input),
});

export const deleteTokenMutationOptions = (): CreateMutationOptions<void, ApiError, string> => ({
	mutationKey: ['tokens', 'delete'] as const,
	mutationFn: (id) => deleteToken(id),
});

export const appearanceQueryOptions = () =>
	queryOptions({
		queryKey: ['appearance'] as const,
		queryFn: () => api<UserAppearance>('/users/me/appearance'),
		staleTime: 300_000,
		retry: 0,
	});

export async function saveAppearance(patch: UserAppearance): Promise<UserAppearance> {
	return api<UserAppearance>('/users/me/appearance', { method: 'PUT', body: patch });
}

export const inboxQueryOptions = () =>
	queryOptions({
		queryKey: ['notifications', 'inbox'] as const,
		queryFn: async () => (await listInbox({ limit: 10 })).items,
		staleTime: 30_000,
		retry: 0,
	});

export const insightsQueryOptions = () =>
	queryOptions({
		queryKey: ['insights', 'usage'] as const,
		queryFn: () => api<InsightsSummary>('/insights/usage'),
		staleTime: 300_000,
		retry: 0,
	});
