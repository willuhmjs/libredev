import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function source(...segments: string[]): string {
	return readFileSync(new URL(`./${segments.join('/')}`, import.meta.url), 'utf8');
}

/** Pin the executable UI contract without requiring a browser test runner. */
describe('organization Roles route', () => {
	const page = source('+page.svelte');

	it('uses the selected organization for role and member queries', () => {
		expect(page).toContain('useOrganizationContext');
		expect(page).toContain("queryKey: ['organization-roles', organizationId]");
		expect(page).toContain("queryKey: ['organization-members', organizationId]");
		expect(page).toContain('listOrganizationRoles');
		expect(page).toContain('listOrganizationMembers');
	});

	it('provides loading, error, and empty states for both catalogs', () => {
		expect(page).toContain('pending={catalog.isPending}');
		expect(page).toContain('error={catalog.error}');
		expect(page).toContain('empty={roles.length === 0}');
		expect(page).toContain('errorTitle="Roles unavailable"');
		expect(page).toContain('emptyTitle="No roles yet"');
		expect(page).toContain('pending={members.isPending}');
		expect(page).toContain('emptyTitle="No members"');
	});

	it('wires CRUD, assignment, and confirmation dialogs', () => {
		expect(page).toContain('createOrganizationRole');
		expect(page).toContain('updateOrganizationRole');
		expect(page).toContain('deleteOrganizationRole');
		expect(page).toContain('setOrganizationMemberRoles');
		expect(page).toContain('bind:open={deleteOpen}');
		expect(page).toContain('Delete custom role?');
		expect(page).toContain('bind:open={assignmentOpen}');
		expect(page).toContain('assignmentDelta.added');
		expect(page).toContain('assignmentDelta.removed');
	});

	it('keeps system roles read-only and exposes permission effects', () => {
		expect(page).toContain('canEditCustomRole');
		expect(page).toContain('Built-in and system roles are read-only.');
		expect(page).toContain('<option value="allow">Allow</option>');
		expect(page).toContain('<option value="deny">Deny</option>');
		expect(page).toContain('permissions beyond your own authority');
	});

	it('surfaces mutation failures instead of closing the dialog silently', () => {
		expect(page).toContain('role="alert">{formError}');
		expect(page).toContain('role="alert">{deleteError}');
		expect(page).toContain('role="alert">{assignmentError}');
		expect(page).toContain('loading={saving}');
		expect(page).toContain('loading={deleteBusy}');
		expect(page).toContain('loading={assignmentBusy}');
	});
});
