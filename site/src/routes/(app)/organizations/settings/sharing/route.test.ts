import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function source(...segments: string[]): string {
	return readFileSync(new URL(`./${segments.join('/')}`, import.meta.url), 'utf8');
}

/** Pin the executable UI contract without requiring a browser test runner. */
describe('organization workspace-sharing settings route', () => {
	const page = source('+page.svelte');

	it('scopes reads and writes to the selected organization', () => {
		expect(page).toContain('useOrganizationContext');
		expect(page).toContain('context.organizationId');
		expect(page).toContain('workspaceSharingSettingsQueryOptions(organizationId)');
		expect(page).toContain('updateWorkspaceSharingMutationOptions()');
		expect(page).toContain('organizationId: orgId');
	});

	it('offers exactly the three policy modes on the wire vocabulary', () => {
		for (const mode of ["'everyone'", "'service_accounts'", "'none'"]) {
			expect(page).toContain(`value: ${mode}`);
		}
		expect(page).toContain('name="shareable_workspace_owners"');
		expect(page).toContain('bind:group={selected}');
	});

	it('warns about immediate revocation before applying a stricter mode', () => {
		expect(page).toContain('changeRevokesShares(current, selected)');
		// The two revoking modes carry explicit removal copy naming who loses
		// access; `everyone` carries none.
		expect(page).toContain(
			'removes the existing shares on every workspace NOT owned by a service account'
		);
		expect(page).toContain('removes ALL existing workspace shares');
		expect(page).toContain('window.confirm(');
		expect(page).toContain('role="alert"');
	});

	it('refreshes the sharing views it just revoked from', () => {
		// A committed stricter policy already stripped ACLs server-side, so
		// the settings row AND workspace queries must be re-read.
		expect(page).toContain(
			'queryClient.setQueryData(organizationSharingKeys.settings(orgId), next)'
		);
		expect(page).toContain('invalidateQueries({ queryKey: organizationSharingKeys.all })');
		expect(page).toContain("invalidateQueries({ queryKey: ['workspaces'] })");
	});

	it('gates editing on organization update while the server stays authoritative', () => {
		expect(page).toContain(
			"authorizationCheckQueryOptions({ action: 'update', resource: 'organization' })"
		);
		expect(page).toContain('canUpdate.data?.allowed === false');
		expect(page).toContain(
			'fieldset class="flex flex-col gap-3" disabled={canUpdate.data?.allowed === false}'
		);
	});

	it('provides loading, error, and empty states plus surfaced failures', () => {
		expect(page).toContain('pending={settings.isPending}');
		expect(page).toContain('error={settings.error}');
		expect(page).toContain('errorTitle="Sharing policy unavailable"');
		expect(page).toContain('title="No organization selected"');
		expect(page).toContain('role="alert">{formError}');
		expect(page).toContain('loading={update.isPending}');
	});

	it('sends only the mode field, never the deprecated boolean', () => {
		expect(page).toContain('request: { shareable_workspace_owners: selected }');
		expect(page).not.toContain('sharing_disabled:');
	});
});
