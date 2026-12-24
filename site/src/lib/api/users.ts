/**
 * User directory API against the delivered modules
 * `crates/libredev-server/src/backfill/users.rs` (reads and self-service)
 * and `crates/libredev-server/src/users/users_handlers.rs` (administration),
 * mounted at:
 *
 *   GET    /users/me                  (User; the app guard's session check)
 *   PATCH  /users/me                  (User; name/username/email/avatar_url only)
 *   GET    /users                     (Page<User>; q, status, organization_id, service_account, limit, after)
 *   GET    /users/{user}              (User; UUID or case-insensitive username)
 *   POST   /users                     (CreateUserRequest -> 201 User; service_account creates a machine principal)
 *   GET    /users/roles               ({ roles: AssignableRole[] }; requires read user)
 *   PATCH  /users/{user}              (UpdateUserRequest -> User)
 *   PUT    /users/{user}/profile      (UpdateProfileRequest -> User; owner surface)
 *   PUT    /users/{user}/password     (UpdatePasswordRequest -> User; revokes sessions)
 *   PUT    /users/{user}/roles        (UpdateSiteRolesRequest -> User; replaces site roles)
 *   PUT    /users/{user}/status/activate (User)
 *   PUT    /users/{user}/status/suspend  (User; refuses self and site-owner holders)
 *   DELETE /users/{user}              ({ id, username, deleted }; refuses self-delete)
 *   GET    /users/{user}/organizations   ({ organizations: UserOrganization[] })
 *
 * The `User` wire shape is field-for-field the `User` type the frontend
 * already pins in `types.gen.ts`. The request DTOs below mirror the strict
 * (`deny_unknown_fields`) server models in `users/model.rs`: unknown fields
 * are a 400, so the helpers send exactly the fields the server declares.
 */

import { list } from './list';
import { api } from './client';
import type { Page, User } from './types.gen';

/** The `User` wire shape returned by every route in this module. */
export type { User };

/** `POST /users` body; mirrors `users::model::CreateUserRequest`. */
export interface CreateUserRequest {
	username: string;
	/** Required for human users; must be empty for a service account. */
	email?: string;
	/** Full/display name; the server defaults it to the username. */
	name?: string;
	/** Human users only; service accounts must omit this. */
	password?: string;
	/** `none` is required for service accounts; humans use `password`. */
	login_type?: 'password' | 'none';
	/** Defaults to the default organization when omitted. */
	organization_ids?: string[];
	/** Initial status; humans default to `dormant`, machines to `active`. */
	status?: 'dormant' | 'active' | 'suspended';
	/** Create a non-interactive machine principal. */
	service_account?: boolean;
}

/** `PATCH /users/{user}` body; mirrors `users::model::UpdateUserRequest`. */
export interface UpdateUserRequest {
	username?: string;
	email?: string;
	name?: string;
	/** Empty string clears the avatar URL. */
	avatar_url?: string;
}

/** `PUT /users/{user}/password` body; mirrors `users::model::UpdatePasswordRequest`. */
export interface UpdateUserPasswordRequest {
	/** Required when changing your own password; omitted for an admin reset. */
	old_password?: string;
	password: string;
}

/** `PUT /users/{user}/roles` body: the site-scope set, replaced whole. */
export interface UpdateSiteRolesRequest {
	roles: string[];
}

/** One grant statement carried by a role-catalog row. */
export interface RoleGrant {
	level: string;
	effect: string;
	resource_type: string;
	action: string;
}

/** One row of `GET /users/roles`; mirrors `users::model::RoleResponse`. */
export interface AssignableRole {
	id: string;
	name: string;
	display_name: string;
	/** `null` marks a site-scope role (the assignable set for `/users/{user}/roles`). */
	organization_id: string | null;
	is_system: boolean;
	grants: RoleGrant[];
}

/** One row of `GET /users/{user}/organizations` (`OrganizationResponse`). */
export interface UserOrganization {
	id: string;
	name: string;
	display_name: string;
	description: string;
	icon: string;
	is_default: boolean;
	default_member_roles: string[];
	created_at: string;
	updated_at: string;
}

/** `DELETE /users/{user}` acknowledgement body. */
export interface DeleteUserResult {
	id: string;
	username: string;
	deleted: boolean;
}

export interface UsersFilter {
	/** Substring over username, email, and full name. */
	q?: string;
	/** active | dormant | suspended. */
	status?: string;
	organization_id?: string;
	/** true lists machine principals; false lists human users. */
	service_account?: boolean;
	limit?: number;
	after?: string;
}

/** `GET /users`: cursor-paginated directory page. */
export function listUsers(filter: UsersFilter = {}): Promise<Page<User>> {
	return list<User>('/users', {
		q: filter.q,
		status: filter.status,
		organization_id: filter.organization_id,
		service_account:
			filter.service_account === undefined ? undefined : String(filter.service_account),
		limit: filter.limit,
		after: filter.after,
	});
}

/** `GET /users/{username-or-id}`. */
export function getUser(identifier: string): Promise<User> {
	return api<User>(`/users/${encodeURIComponent(identifier)}`);
}

/** `GET /users/me`. */
export function getMyProfile(): Promise<User> {
	return api<User>('/users/me');
}

/**
 * `POST /users`: admin create. The server answers 201 with the created
 * `User`; 409 (duplicate field) and 400 validations ride the spec-17
 * envelope as `ApiError`.
 */
export function createUser(request: CreateUserRequest): Promise<User> {
	return api<User>('/users', { method: 'POST', body: request });
}

/**
 * `GET /users/roles`: the full role catalog (site and organization scope).
 * Callers filter to site-scope rows (`organization_id === null`) before
 * building a `PUT /users/{user}/roles` body.
 */
export async function listAssignableRoles(): Promise<AssignableRole[]> {
	const body = await api<{ roles: AssignableRole[] }>('/users/roles');
	return body.roles;
}

/** `PATCH /users/{user}`: profile mutation (self or `update` on `user`). */
export function updateUser(identifier: string, request: UpdateUserRequest): Promise<User> {
	return api<User>(`/users/${encodeURIComponent(identifier)}`, {
		method: 'PATCH',
		body: request,
	});
}

/**
 * `PUT /users/{user}/password`: admin reset (no `old_password`) or a
 * self-service change that proves the current password. Every session is
 * revoked server-side on success.
 */
export function updateUserPassword(
	identifier: string,
	request: UpdateUserPasswordRequest
): Promise<User> {
	return api<User>(`/users/${encodeURIComponent(identifier)}/password`, {
		method: 'PUT',
		body: request,
	});
}

/** `PUT /users/{user}/roles`: replace the site-scope role set (names). */
export function updateUserSiteRoles(identifier: string, roles: string[]): Promise<User> {
	return api<User>(`/users/${encodeURIComponent(identifier)}/roles`, {
		method: 'PUT',
		body: { roles } satisfies UpdateSiteRolesRequest,
	});
}

/** `PUT /users/{user}/status/activate`. */
export function activateUser(identifier: string): Promise<User> {
	return api<User>(`/users/${encodeURIComponent(identifier)}/status/activate`, {
		method: 'PUT',
	});
}

/** `PUT /users/{user}/status/suspend`; refuses self and site-owner holders. */
export function suspendUser(identifier: string): Promise<User> {
	return api<User>(`/users/${encodeURIComponent(identifier)}/status/suspend`, {
		method: 'PUT',
	});
}

/** `DELETE /users/{user}`; refuses self-delete and workspace-owning users. */
export function deleteUser(identifier: string): Promise<DeleteUserResult> {
	return api<DeleteUserResult>(`/users/${encodeURIComponent(identifier)}`, {
		method: 'DELETE',
	});
}

/** `GET /users/{user}/organizations`: the `{ organizations }` envelope. */
export async function listUserOrganizations(identifier: string): Promise<UserOrganization[]> {
	const body = await api<{ organizations: UserOrganization[] }>(
		`/users/${encodeURIComponent(identifier)}/organizations`
	);
	return body.organizations;
}
