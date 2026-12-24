/**
 * Organization CRUD + membership API against the delivered module
 * `crates/libredev-server/src/users/orgs_handlers.rs`, mounted at:
 *
 *   GET    /organizations                                 ({ organizations: Organization[] })
 *   POST   /organizations                                 (CreateOrganizationRequest -> Organization)
 *   GET    /organizations/{organization}                  (Organization)
 *   PATCH  /organizations/{organization}                  (UpdateOrganizationRequest -> Organization)
 *   DELETE /organizations/{organization}                  ({ id, deleted })
 *   GET    /organizations/{organization}/members          ({ members: OrganizationMember[] })
 *   GET    /organizations/{organization}/members/{user}   (OrganizationMember)
 *   POST   /organizations/{organization}/members          ({ user_id, roles } -> { user })
 *   DELETE /organizations/{organization}/members/{user}   ({ user_id, organization_id, deleted })
 *   GET    /organizations/{organization}/members/roles    ({ roles: AssignableRole[] })
 *   PUT    /organizations/{organization}/members/{user}/roles ({ roles } -> echo)
 *
 * `{organization}` resolves by UUID or slug and `{user}` by UUID or
 * username server-side, so callers pass whichever identifier they hold.
 * Types are hand-maintained mirrors of the Rust DTOs (`OrganizationResponse`,
 * `OrganizationMemberResponse`, `RoleResponse`); `types.gen.ts` is generated
 * and stays untouched. Members carry the full `User` payload.
 */

import { api } from './client';
import type { User } from './types.gen';

/** `GET /organizations/{organization}` response (`OrganizationResponse`). */
export interface OrganizationDetail {
	id: string;
	name: string;
	display_name: string;
	description: string;
	icon: string;
	is_default: boolean;
	/** Roles new members receive automatically (`default_member_roles`). */
	default_member_roles: string[];
	created_at: string;
	updated_at: string;
}

/** One row of the organization-member collection and single-member reads. */
export interface OrganizationMember {
	/** When the user joined this organization (ISO 8601). */
	joined_at: string;
	/** Org-scope role names assigned to this user inside this organization. */
	roles: string[];
	/** Full user payload, field-for-field the shared `User` shape. */
	user: User;
}

/** One grant statement inside a role-catalog row. */
export interface RoleGrant {
	/** `site`, `org`, `org_member`, or `user`. */
	level: string;
	/** `allow` or `deny`. */
	effect: string;
	/** Resource type pattern; `*` is the wildcard. */
	resource_type: string;
	/** Action pattern; `*` is the wildcard. */
	action: string;
}

/** One row of `GET /organizations/{organization}/members/roles`. */
export interface AssignableRole {
	id: string;
	name: string;
	display_name: string;
	/** Owning organization; `null` for site-scope roles. */
	organization_id: string | null;
	is_system: boolean;
	grants: RoleGrant[];
}

export interface CreateOrganizationRequest {
	/** Unique slug; 1–64 lowercase letters, digits, `-` or `_`. */
	name: string;
	display_name?: string;
	description?: string;
	icon?: string;
}

export type UpdateOrganizationBase = Partial<CreateOrganizationRequest>;

/**
 * `PATCH /organizations/{organization}` body. Besides the identity fields,
 * `default_member_roles` replaces the organization roles every new member
 * automatically receives: omit the key to preserve the stored set, send a
 * list (possibly empty) to replace it. Names must exist as roles of this
 * organization; duplicates are rejected server-side with 400.
 */
export interface UpdateOrganizationRequest extends UpdateOrganizationBase {
	default_member_roles?: string[];
}

/** `GET /organizations/{organization}`: one readable organization. */
export function getOrganization(organization: string): Promise<OrganizationDetail> {
	return api<OrganizationDetail>(`/organizations/${encodeURIComponent(organization)}`);
}

/** `POST /organizations`: create an organization; the creator joins it. */
export function createOrganization(
	request: CreateOrganizationRequest
): Promise<OrganizationDetail> {
	return api<OrganizationDetail>('/organizations', { method: 'POST', body: request });
}

/** `PATCH /organizations/{organization}`: replace present fields only. */
export function updateOrganization(
	organization: string,
	request: UpdateOrganizationRequest
): Promise<OrganizationDetail> {
	return api<OrganizationDetail>(`/organizations/${encodeURIComponent(organization)}`, {
		method: 'PATCH',
		body: request,
	});
}

/**
 * `DELETE /organizations/{organization}`. The server refuses the default
 * organization and any organization that still has members or workspaces
 * (409), so callers surface the message instead of pre-checking.
 */
export function deleteOrganization(
	organization: string
): Promise<{ id: string; deleted: boolean }> {
	return api(`/organizations/${encodeURIComponent(organization)}`, { method: 'DELETE' });
}

/** `GET /organizations/{organization}/members`: the `{ members }` envelope. */
export async function listOrganizationMembers(organization: string): Promise<OrganizationMember[]> {
	const body = await api<{ members: OrganizationMember[] }>(
		`/organizations/${encodeURIComponent(organization)}/members`
	);
	return body.members;
}

/** `GET /organizations/{organization}/members/{user}`: one member projection. */
export function getOrganizationMember(
	organization: string,
	user: string
): Promise<OrganizationMember> {
	return api<OrganizationMember>(
		`/organizations/${encodeURIComponent(organization)}/members/${encodeURIComponent(user)}`
	);
}

/**
 * `POST /organizations/{organization}/members`: attach a live user, optionally
 * assigning in-org roles in the same request. 409 when already a member.
 */
export function addOrganizationMember(
	organization: string,
	request: { user_id: string; roles?: string[] }
): Promise<{ user: User | null }> {
	return api(`/organizations/${encodeURIComponent(organization)}/members`, {
		method: 'POST',
		body: request,
	});
}

/**
 * `DELETE /organizations/{organization}/members/{user}`: drops the membership
 * and the user's role assignments inside that organization only.
 */
export function removeOrganizationMember(
	organization: string,
	userId: string
): Promise<{ user_id: string; organization_id: string; deleted: boolean }> {
	return api(
		`/organizations/${encodeURIComponent(organization)}/members/${encodeURIComponent(userId)}`,
		{ method: 'DELETE' }
	);
}

/**
 * `GET /organizations/{organization}/members/roles`: the role catalog
 * assignable inside this organization (its org-scope roles).
 */
export async function listAssignableMemberRoles(organization: string): Promise<AssignableRole[]> {
	const body = await api<{ roles: AssignableRole[] }>(
		`/organizations/${encodeURIComponent(organization)}/members/roles`
	);
	return body.roles;
}

/**
 * `PUT /organizations/{organization}/members/{user}/roles`: replace the
 * member's in-org role set whole. Adding roles needs `assign`, removing
 * needs `unassign`; the server stays authoritative either way.
 */
export function updateMemberRoles(
	organization: string,
	userId: string,
	roles: string[]
): Promise<{ user_id: string; organization_id: string; roles: string[] }> {
	return api(
		`/organizations/${encodeURIComponent(organization)}/members/${encodeURIComponent(userId)}/roles`,
		{ method: 'PUT', body: { roles } }
	);
}
