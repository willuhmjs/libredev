import type { OrganizationRole, OrganizationRoleGrant } from './api/organization-roles';

export type GrantEffect = '' | 'allow' | 'deny';
export type GrantSelection = Record<string, GrantEffect>;

export interface OrganizationRoleGrantInput {
	effect: string;
	resource_type: string;
	action: string;
}

export function grantKey(resourceType: string, action: string): string {
	return `${resourceType}::${action}`;
}

/** Convert wire grants to the editor's resource/action/effect map. */
export function selectionFromGrants(grants: OrganizationRoleGrant[]): GrantSelection {
	const selection: GrantSelection = {};
	for (const grant of grants) {
		const key = grantKey(grant.resource_type, grant.action);
		// If legacy data contains both effects, deny is the effective choice;
		// retain that behavior rather than silently turning it into an allow.
		if (selection[key] !== 'deny') selection[key] = grant.effect === 'deny' ? 'deny' : 'allow';
	}
	return selection;
}

/** Convert editor selections back to the strict create/update wire shape. */
export function grantsFromSelection(selection: GrantSelection): OrganizationRoleGrantInput[] {
	return Object.entries(selection)
		.filter((entry): entry is [string, 'allow' | 'deny'] => entry[1] !== '')
		.map(([key, effect]) => {
			const separator = key.indexOf('::');
			return {
				effect,
				resource_type: key.slice(0, separator),
				action: key.slice(separator + 2),
			};
		});
}

export function roleNameError(name: string): string | null {
	const value = name.trim();
	if (!value) return 'Role name is required.';
	if (value.length > 32) return 'Role name must be at most 32 characters.';
	if (value !== name) return 'Role name must not have surrounding whitespace.';
	if (/^(new|create)$/i.test(value)) return 'This name is reserved for a route.';
	if (!/^[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)*$/.test(value)) {
		return 'Use letters, digits, and single hyphens between alphanumeric segments.';
	}
	return null;
}

export function roleDisplayNameError(displayName: string): string | null {
	if (displayName.length > 100) return 'Display name must be at most 100 characters.';
	if (
		displayName.split('').some((character) => {
			const code = character.charCodeAt(0);
			return code <= 0x1f || code === 0x7f;
		})
	) {
		return 'Display name must not contain control characters.';
	}
	return null;
}

export function roleLabel(role: Pick<OrganizationRole, 'display_name' | 'name'>): string {
	return role.display_name || role.name;
}

export function canEditCustomRole(role: Pick<OrganizationRole, 'is_system' | 'built_in'>): boolean {
	return !role.is_system && !role.built_in;
}

/** Compute the two assignment deltas used by the member-role dialog. */
export function assignmentChanges(
	before: readonly string[],
	after: readonly string[]
): { added: string[]; removed: string[] } {
	const beforeSet = new Set(before);
	const afterSet = new Set(after);
	return {
		added: after.filter((role) => !beforeSet.has(role)),
		removed: before.filter((role) => !afterSet.has(role)),
	};
}
