import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function source(...segments: string[]): string {
	return readFileSync(new URL(`./${segments.join('/')}`, import.meta.url), 'utf8');
}

/**
 * Pin the default-member-roles editor contract without a browser runner:
 * the PATCH semantics (present list replaces the stored set whole), the
 * RBAC-aware disabled state, and the loading/error/saved affordances.
 */
describe('organization settings default member roles editor', () => {
	const page = source('+page.svelte');

	it('edits the roles of the selected organization only', () => {
		expect(page).toContain('useOrganizationContext');
		expect(page).toContain('memberRolesQueryOptions(organizationId)');
		expect(page).toContain('organizationId: orgId');
	});

	it('seeds checkboxes from the stored set, normalized like the server', () => {
		// The PATCH contract lowercases and the resolver matches
		// case-insensitively; seeding normalized keeps `dirty` quiet.
		expect(page).toContain('org.default_member_roles.map((role) => role.trim().toLowerCase())');
		expect(page).toContain('bind:group={defaultRoles}');
	});

	it('saves the full checkbox selection as a whole-set replacement', () => {
		expect(page).toContain('request: { default_member_roles: defaultRoles }');
		// The identity form must not silently ride along, and the defaults
		// form must not silently omit the array (omission preserves server-side).
		expect(page).toContain('onsubmit={saveDefaults}');
		expect(page).toContain('onsubmit={submit}');
	});

	it('gates editing on organization update while the server stays authoritative', () => {
		expect(page).toContain(
			"authorizationCheckQueryOptions({ action: 'update', resource: 'organization' })"
		);
		expect(page).toContain('const canEditOrg = $derived(canUpdate.data?.allowed !== false)');
		expect(page).toContain('disabled={!canEditOrg}');
	});

	it('surfaces stale defaults whose role row was deleted', () => {
		expect(page).toContain('role no longer exists — uncheck and save to remove');
		// Re-saving a missing name would be a server-side 400, so saving is
		// blocked until the stale entry is unchecked.
		expect(page).toContain('missingDefaultNames.length > 0');
	});

	it('provides loading, error, saved, and inline-failure states', () => {
		expect(page).toContain('{#if memberRoles.isPending}');
		expect(page).toContain('memberRoles.refetch()');
		expect(page).toContain('defaultsError = errorMessage(error');
		for (const roleAttr of ['role="status"', 'role="alert"']) {
			expect(page).toContain(roleAttr);
		}
		expect(page).toContain('aria-labelledby="default-member-roles"');
	});
});
