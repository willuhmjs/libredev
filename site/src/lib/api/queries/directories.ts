import { queryOptions, type CreateMutationOptions } from '@tanstack/svelte-query';
import { ApiError, api } from '../client';
import { listItems } from '../list';
import { getAuditLogs, type AuditLogFilter } from '../audit';
import {
	createOrganizationGroup,
	deleteGroup,
	getGroup,
	listGroupMembers,
	listOrganizationGroups,
	listOrganizations,
	listQuotaPolicies,
	replaceGroupMembers,
	updateGroup,
	type DeleteGroupResult,
	type UpdateGroupRequest,
} from '../directories';
import { listInbox } from '../notifications';
import { NOTIFICATION_REST_POLL_INTERVAL_MS } from './notifications';
import { listProvisionerKeys } from '../provisioners';
import {
	createToken,
	deleteToken,
	getTokenConfig,
	listUserTokens,
	type CreateTokenInput,
	type TokenListFilters,
} from '../tokens';
import type { AppearanceSettings, AppearanceUpdate } from '../../appearance';
import type {
	CreateGroupRequest,
	CreatedToken,
	Group,
	GroupMembersRequest,
	InsightsSummary,
	Provisioner,
	User,
} from '../types.gen';

export const usersQueryOptions = (filter?: { q?: string; status?: string }) =>
	queryOptions({
		queryKey: ['users', filter ?? {}] as const,
		queryFn: () => listItems<User>('/users', { q: filter?.q, status: filter?.status, limit: 50 }),
		retry: 0,
	});

/** `GET /organizations`: every organization visible to the signed-in user. */
export const organizationsQueryOptions = () =>
	queryOptions({
		queryKey: ['organizations'] as const,
		queryFn: () => listOrganizations(),
		retry: 0,
	});

/**
 * Group cache keys always include the organization as well as the group id.
 * The list key retains its original `['groups', organizationId]` shape so the
 * existing create page invalidation continues to work.
 */
export const groupKeys = {
	all: ['groups'] as const,
	list: (organizationId: string) => [...groupKeys.all, organizationId] as const,
	detail: (organizationId: string, groupId: string) =>
		[...groupKeys.all, 'detail', organizationId, groupId] as const,
	members: (organizationId: string, groupId: string) =>
		[...groupKeys.all, 'members', organizationId, groupId] as const,
};

export const quotaKeys = {
	all: ['quotas'] as const,
	list: (organizationId: string) => [...quotaKeys.all, organizationId] as const,
};

/**
 * `GET /organizations/{org}/groups` answers the `{ groups }` envelope with the
 * delivered `GroupResponse` rows (`members_count`, `quota_allowance_credits`,
 * and deprecated `quota_allowance_ms`); it is uncursored.
 */
export const groupsQueryOptions = (organizationId: string | undefined) =>
	queryOptions({
		queryKey: groupKeys.list(organizationId ?? ''),
		queryFn: () => listOrganizationGroups(organizationId ?? ''),
		enabled: Boolean(organizationId),
		retry: 0,
	});

/** `GET /groups/{group}` for a group already found in the selected organization. */
export const groupDetailQueryOptions = (
	organizationId: string | undefined,
	groupId: string | undefined
) =>
	queryOptions({
		queryKey: groupKeys.detail(organizationId ?? '', groupId ?? ''),
		queryFn: () => getGroup(groupId ?? ''),
		enabled: Boolean(organizationId && groupId),
		retry: 0,
	});

/** `GET /groups/{group}/members`, isolated by both organization and group. */
export const groupMembersQueryOptions = (
	organizationId: string | undefined,
	groupId: string | undefined
) =>
	queryOptions({
		queryKey: groupKeys.members(organizationId ?? '', groupId ?? ''),
		queryFn: () => listGroupMembers(groupId ?? ''),
		enabled: Boolean(organizationId && groupId),
		retry: 0,
	});

/**
 * `GET /organizations/{org}/quotas`: plain array of per-owner policies with
 * generic credit/day values and deprecated millisecond compatibility fields.
 * Rows are addressed by `owner_id`; they have no client-visible id.
 */
export const quotasQueryOptions = (organizationId: string | undefined) =>
	queryOptions({
		queryKey: quotaKeys.list(organizationId ?? ''),
		queryFn: () => listQuotaPolicies(organizationId ?? ''),
		enabled: Boolean(organizationId),
		retry: 0,
	});

export interface CreateGroupMutationInput {
	organizationId: string;
	request: CreateGroupRequest;
}

/** Create a group in the selected organization; the server remains the RBAC authority. */
export const createGroupMutationOptions = (): CreateMutationOptions<
	Group,
	ApiError,
	CreateGroupMutationInput
> => ({
	mutationKey: ['groups', 'create'] as const,
	mutationFn: ({ organizationId, request }) => createOrganizationGroup(organizationId, request),
});

export interface GroupMutationInput {
	/** Canonical organization id, retained in the mutation contract for scoping. */
	organizationId: string;
	groupId: string;
}

export interface UpdateGroupInput extends GroupMutationInput {
	request: UpdateGroupRequest;
}

/** Update identity or credit quota fields without changing server RBAC. */
export const updateGroupMutationOptions = (): CreateMutationOptions<
	Group,
	ApiError,
	UpdateGroupInput
> => ({
	mutationKey: [...groupKeys.all, 'update'] as const,
	mutationFn: ({ groupId, request }) => updateGroup(groupId, request),
});

export interface ReplaceGroupMembersInput extends GroupMutationInput {
	/** The complete desired member set, never just the added or removed ids. */
	users: string[];
}

/** Replace group membership and return the server's full user payloads. */
export const replaceGroupMembersMutationOptions = (): CreateMutationOptions<
	User[],
	ApiError,
	ReplaceGroupMembersInput
> => ({
	mutationKey: [...groupKeys.all, 'members', 'replace'] as const,
	mutationFn: ({ groupId, users }) =>
		replaceGroupMembers(groupId, { users } satisfies GroupMembersRequest),
});

export const deleteGroupMutationOptions = (): CreateMutationOptions<
	DeleteGroupResult,
	ApiError,
	GroupMutationInput
> => ({
	mutationKey: [...groupKeys.all, 'delete'] as const,
	mutationFn: ({ groupId }) => deleteGroup(groupId),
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
		queryFn: async () => (await listProvisionerKeys()).items,
		retry: 0,
	});

export const tokensQueryOptions = (filters: TokenListFilters = {}) =>
	queryOptions({
		queryKey: ['tokens', filters] as const,
		queryFn: () => listUserTokens('me', filters),
		retry: 0,
	});

export const fleetTokensQueryOptions = (user: string, filters: TokenListFilters = {}) =>
	queryOptions({
		queryKey: ['tokens', 'fleet', user, filters] as const,
		queryFn: () => listUserTokens(user, filters),
		retry: 0,
	});

export const tokenConfigQueryOptions = () =>
	queryOptions({
		queryKey: ['tokens', 'config'] as const,
		queryFn: () => getTokenConfig(),
		staleTime: 300_000,
		retry: 0,
	});

export const createTokenMutationOptions = (): CreateMutationOptions<
	CreatedToken,
	ApiError,
	CreateTokenInput
> => ({
	mutationKey: ['tokens', 'create'] as const,
	mutationFn: (input) => createToken(input),
});

export const deleteTokenMutationOptions = (): CreateMutationOptions<void, ApiError, string> => ({
	mutationKey: ['tokens', 'delete'] as const,
	mutationFn: (id) => deleteToken(id),
});

export const appearanceQueryKey = (userId?: string) =>
	['appearance', userId ?? 'anonymous'] as const;

export const appearanceQueryOptions = (userId?: string) =>
	queryOptions({
		queryKey: appearanceQueryKey(userId),
		queryFn: () => api<AppearanceSettings>('/users/me/appearance'),
		// The root and settings page share this user-scoped cache. Anonymous
		// auth screens never issue a request for another user's preferences.
		enabled: Boolean(userId),
		staleTime: 300_000,
		retry: 0,
	});

export async function saveAppearance(patch: AppearanceUpdate): Promise<AppearanceSettings> {
	return api<AppearanceSettings>('/users/me/appearance', { method: 'PUT', body: patch });
}

export const inboxQueryOptions = () =>
	queryOptions({
		queryKey: ['notifications', 'inbox'] as const,
		queryFn: async () => (await listInbox({ limit: 10 })).items,
		staleTime: 30_000,
		refetchInterval: NOTIFICATION_REST_POLL_INTERVAL_MS,
		retry: 0,
	});

export const insightsQueryOptions = () =>
	queryOptions({
		queryKey: ['insights', 'usage'] as const,
		queryFn: () => api<InsightsSummary>('/insights/usage'),
		staleTime: 300_000,
		retry: 0,
	});
