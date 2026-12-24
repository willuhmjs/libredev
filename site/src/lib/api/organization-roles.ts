/**
 * Hand-maintained client for the organization custom-role surface.
 * Generated API files are deliberately not touched.
 */

import { api } from './client';

export interface OrganizationRoleGrant {
	level: string;
	effect: string;
	resource_type: string;
	action: string;
}

export interface OrganizationRole {
	id: string;
	name: string;
	display_name: string;
	organization_id: string | null;
	is_system: boolean;
	grants: OrganizationRoleGrant[];
	assignable: boolean;
	built_in: boolean;
}

export interface RolePermissionOption {
	resource_type: string;
	actions: string[];
}

export interface OrganizationRoleCatalog {
	roles: OrganizationRole[];
	permission_catalog: RolePermissionOption[];
}

export interface OrganizationRoleInput {
	name: string;
	display_name?: string;
	grants: Array<{
		effect: string;
		resource_type: string;
		action: string;
	}>;
}

function organizationPath(organization: string, suffix = ''): string {
	return `/organizations/${encodeURIComponent(organization)}/members/roles${suffix}`;
}

export async function listOrganizationRoles(
	organization: string
): Promise<OrganizationRoleCatalog> {
	return api<OrganizationRoleCatalog>(organizationPath(organization));
}

export function getOrganizationRole(organization: string, role: string): Promise<OrganizationRole> {
	return api<OrganizationRole>(organizationPath(organization, `/${encodeURIComponent(role)}`));
}

export function createOrganizationRole(
	organization: string,
	request: OrganizationRoleInput
): Promise<OrganizationRole> {
	return api<OrganizationRole>(organizationPath(organization), { method: 'POST', body: request });
}

export function updateOrganizationRole(
	organization: string,
	request: OrganizationRoleInput
): Promise<OrganizationRole> {
	return api<OrganizationRole>(organizationPath(organization), { method: 'PUT', body: request });
}

export async function deleteOrganizationRole(organization: string, role: string): Promise<void> {
	return api<void>(organizationPath(organization, `/${encodeURIComponent(role)}`), {
		method: 'DELETE',
	});
}

/** Replace one member's organization role set, including custom roles. */
export function setOrganizationMemberRoles(
	organization: string,
	user: string,
	roles: string[]
): Promise<{ user_id: string; organization_id: string; roles: string[] }> {
	return api(
		`/organizations/${encodeURIComponent(organization)}/members/${encodeURIComponent(user)}/roles`,
		{
			method: 'PUT',
			body: { roles },
		}
	);
}
