/**
 * Query/mutation factories for the organization surface. Every organization-
 * scoped key embeds the organization id, so data for one organization can
 * never be served for another: switching organizations changes the key and
 * the reactive query refetches from scratch.
 *
 * The plain organization list stays `organizationsQueryOptions` in
 * `./directories.ts` (key `['organizations']`); detail, member, and role keys
 * nest under it so create/update/delete mutations invalidate the list too.
 */

import { queryOptions, type CreateMutationOptions } from '@tanstack/svelte-query';
import { ApiError } from '../client';
import {
	addOrganizationMember,
	createOrganization,
	deleteOrganization,
	getOrganization,
	getOrganizationMember,
	listAssignableMemberRoles,
	listOrganizationMembers,
	removeOrganizationMember,
	updateMemberRoles,
	updateOrganization,
	type CreateOrganizationRequest,
	type OrganizationDetail,
	type UpdateOrganizationRequest,
} from '../organizations';
import type { User } from '../types.gen';

export const organizationKeys = {
	all: ['organizations'] as const,
	detail: (organizationId: string) => [...organizationKeys.all, 'detail', organizationId] as const,
	members: (organizationId: string) =>
		[...organizationKeys.all, 'members', organizationId] as const,
	memberDetails: (organizationId: string) =>
		[...organizationKeys.all, 'member-detail', organizationId] as const,
	memberDetail: (organizationId: string, userId: string) =>
		[...organizationKeys.memberDetails(organizationId), userId] as const,
	memberRoles: (organizationId: string) =>
		[...organizationKeys.all, 'member-roles', organizationId] as const,
};

/** `GET /organizations/{organization}` for the selected organization. */
export const organizationDetailQueryOptions = (organizationId: string | undefined) =>
	queryOptions({
		queryKey: organizationKeys.detail(organizationId ?? ''),
		queryFn: () => getOrganization(organizationId ?? ''),
		enabled: Boolean(organizationId),
		retry: 0,
	});

/** `GET /organizations/{organization}/members`: live members with roles. */
export const organizationMembersQueryOptions = (organizationId: string | undefined) =>
	queryOptions({
		queryKey: organizationKeys.members(organizationId ?? ''),
		queryFn: () => listOrganizationMembers(organizationId ?? ''),
		enabled: Boolean(organizationId),
		retry: 0,
	});

/** `GET /organizations/{organization}/members/{user}`: one current member. */
export const organizationMemberQueryOptions = (
	organizationId: string | undefined,
	userId: string | undefined
) =>
	queryOptions({
		queryKey: organizationKeys.memberDetail(organizationId ?? '', userId ?? ''),
		queryFn: () => getOrganizationMember(organizationId ?? '', userId ?? ''),
		enabled: Boolean(organizationId && userId),
		retry: 0,
	});

/** `GET /organizations/{organization}/members/roles`: assignable org roles. */
export const memberRolesQueryOptions = (organizationId: string | undefined) =>
	queryOptions({
		queryKey: organizationKeys.memberRoles(organizationId ?? ''),
		queryFn: () => listAssignableMemberRoles(organizationId ?? ''),
		enabled: Boolean(organizationId),
		retry: 0,
	});

/** Create an organization; the list and the new detail refetch. */
export const createOrganizationMutationOptions = (): CreateMutationOptions<
	OrganizationDetail,
	ApiError,
	CreateOrganizationRequest
> => ({
	mutationKey: ['organizations', 'create'] as const,
	mutationFn: (request) => createOrganization(request),
});

export interface UpdateOrganizationInput {
	organizationId: string;
	request: UpdateOrganizationRequest;
}

/** Replace present organization fields; detail and list stay fresh. */
export const updateOrganizationMutationOptions = (): CreateMutationOptions<
	OrganizationDetail,
	ApiError,
	UpdateOrganizationInput
> => ({
	mutationKey: ['organizations', 'update'] as const,
	mutationFn: ({ organizationId, request }) => updateOrganization(organizationId, request),
});

/** Delete an organization; the server's 409 guards are surfaced as errors. */
export const deleteOrganizationMutationOptions = (): CreateMutationOptions<
	{ id: string; deleted: boolean },
	ApiError,
	string
> => ({
	mutationKey: ['organizations', 'delete'] as const,
	mutationFn: (organizationId) => deleteOrganization(organizationId),
});

export interface AddOrganizationMemberInput {
	organizationId: string;
	userId: string;
	roles: string[];
}

/** Attach a user to the organization, optionally with in-org roles. */
export const addOrganizationMemberMutationOptions = (): CreateMutationOptions<
	{ user: User | null },
	ApiError,
	AddOrganizationMemberInput
> => ({
	mutationKey: ['organizations', 'members', 'add'] as const,
	mutationFn: ({ organizationId, userId, roles }) =>
		addOrganizationMember(organizationId, { user_id: userId, roles }),
});

export interface RemoveOrganizationMemberInput {
	organizationId: string;
	userId: string;
}

/** Drop a membership (and that user's role grants in this organization). */
export const removeOrganizationMemberMutationOptions = (): CreateMutationOptions<
	{ user_id: string; organization_id: string; deleted: boolean },
	ApiError,
	RemoveOrganizationMemberInput
> => ({
	mutationKey: ['organizations', 'members', 'remove'] as const,
	mutationFn: ({ organizationId, userId }) => removeOrganizationMember(organizationId, userId),
});

export interface UpdateMemberRolesInput {
	organizationId: string;
	userId: string;
	roles: string[];
}

/** Replace one member's in-org role set whole. */
export const updateMemberRolesMutationOptions = (): CreateMutationOptions<
	{ user_id: string; organization_id: string; roles: string[] },
	ApiError,
	UpdateMemberRolesInput
> => ({
	mutationKey: ['organizations', 'members', 'roles'] as const,
	mutationFn: ({ organizationId, userId, roles }) =>
		updateMemberRoles(organizationId, userId, roles),
});
