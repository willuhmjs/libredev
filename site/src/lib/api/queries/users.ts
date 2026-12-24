import { queryOptions, type CreateMutationOptions } from '@tanstack/svelte-query';
import { ApiError } from '../client';
import {
	activateUser,
	createUser,
	deleteUser,
	getUser,
	listAssignableRoles,
	listUserOrganizations,
	listUsers,
	suspendUser,
	updateUser,
	updateUserPassword,
	updateUserSiteRoles,
	type CreateUserRequest,
	type DeleteUserResult,
	type UpdateUserRequest,
	type UpdateUserPasswordRequest,
	type UsersFilter,
} from '../users';
import type { CreatedToken, User } from '../types.gen';
import { createUserToken, type CreateTokenInput } from '../tokens';

export const userKeys = {
	all: ['users'] as const,
	page: (filter: Record<string, unknown>) => [...userKeys.all, 'page', filter] as const,
	byId: (identifier: string) => [...userKeys.all, 'by-id', identifier] as const,
	roles: () => [...userKeys.all, 'roles'] as const,
	organizations: (identifier: string) => [...userKeys.all, 'organizations', identifier] as const,
};

/** Cursor-paginated `GET /users` page (tabs map to `status`). */
export const usersPageQueryOptions = (filter: UsersFilter = {}) =>
	queryOptions({
		queryKey: userKeys.page({
			q: filter.q,
			status: filter.status,
			organization_id: filter.organization_id,
			service_account: filter.service_account,
			after: filter.after,
			limit: filter.limit ?? 50,
		}),
		queryFn: () => listUsers({ limit: 50, ...filter }),
		retry: 0,
	});

/** `GET /users/{username-or-id}`; the detail route accepts either form. */
export const userQueryOptions = (identifier: string | undefined) =>
	queryOptions({
		queryKey: userKeys.byId(identifier ?? ''),
		queryFn: () => getUser(identifier ?? ''),
		enabled: Boolean(identifier),
		retry: 0,
	});

/**
 * `GET /users/roles`: the whole role catalog. Callers filter to site scope
 * (`organization_id === null`) for the assignable set.
 */
export const assignableRolesQueryOptions = (enabled = true) =>
	queryOptions({
		queryKey: userKeys.roles(),
		queryFn: () => listAssignableRoles(),
		enabled,
		retry: 0,
	});

/**
 * `GET /users/{user}/organizations`: memberships of one user. The subject
 * sees their own rows; everyone else needs `read` on `user`.
 */
export const userOrganizationsQueryOptions = (identifier: string | undefined) =>
	queryOptions({
		queryKey: userKeys.organizations(identifier ?? ''),
		queryFn: () => listUserOrganizations(identifier ?? ''),
		enabled: Boolean(identifier),
		retry: 0,
	});

export const createUserMutationOptions = (): CreateMutationOptions<
	User,
	ApiError,
	CreateUserRequest
> => ({
	mutationKey: [...userKeys.all, 'create'] as const,
	mutationFn: (request) => createUser(request),
});

export interface UpdateUserInput {
	identifier: string;
	request: UpdateUserRequest;
}

export const updateUserMutationOptions = (): CreateMutationOptions<
	User,
	ApiError,
	UpdateUserInput
> => ({
	mutationKey: [...userKeys.all, 'update'] as const,
	mutationFn: ({ identifier, request }) => updateUser(identifier, request),
});

export interface UpdateUserPasswordInput {
	identifier: string;
	request: UpdateUserPasswordRequest;
}

export const updateUserPasswordMutationOptions = (): CreateMutationOptions<
	User,
	ApiError,
	UpdateUserPasswordInput
> => ({
	mutationKey: [...userKeys.all, 'password'] as const,
	mutationFn: ({ identifier, request }) => updateUserPassword(identifier, request),
});

export interface UpdateUserRolesInput {
	identifier: string;
	roles: string[];
}

export const updateUserRolesMutationOptions = (): CreateMutationOptions<
	User,
	ApiError,
	UpdateUserRolesInput
> => ({
	mutationKey: [...userKeys.all, 'roles', 'update'] as const,
	mutationFn: ({ identifier, roles }) => updateUserSiteRoles(identifier, roles),
});

/** `PUT /users/{user}/status/activate`; the variable is the user identifier. */
export const activateUserMutationOptions = (): CreateMutationOptions<User, ApiError, string> => ({
	mutationKey: [...userKeys.all, 'activate'] as const,
	mutationFn: (identifier) => activateUser(identifier),
});

/** `PUT /users/{user}/status/suspend`; the variable is the user identifier. */
export const suspendUserMutationOptions = (): CreateMutationOptions<User, ApiError, string> => ({
	mutationKey: [...userKeys.all, 'suspend'] as const,
	mutationFn: (identifier) => suspendUser(identifier),
});

/** `DELETE /users/{user}`; the variable is the user identifier. */
export const deleteUserMutationOptions = (): CreateMutationOptions<
	DeleteUserResult,
	ApiError,
	string
> => ({
	mutationKey: [...userKeys.all, 'delete'] as const,
	mutationFn: (identifier) => deleteUser(identifier),
});

export interface CreateUserTokenInput {
	identifier: string;
	input: CreateTokenInput;
}

/** `POST /users/{user}/tokens`; the returned secret is shown only once. */
export const createUserTokenMutationOptions = (): CreateMutationOptions<
	CreatedToken,
	ApiError,
	CreateUserTokenInput
> => ({
	mutationKey: [...userKeys.all, 'token', 'create'] as const,
	mutationFn: ({ identifier, input }) => createUserToken(identifier, input),
});
