import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const source = readFileSync(new URL('./workspace-app-manager.svelte', import.meta.url), 'utf8');

describe('workspace app manager forms and states', () => {
	it('uses the list, detail, create, update, and delete query/mutation helpers', () => {
		expect(source).toContain('appsQueryOptions(agentId)');
		expect(source).toContain('appQueryOptions(agentId, activeSlug)');
		expect(source).toContain('createAppMutationOptions(agentId, queryClient)');
		expect(source).toContain('updateAppMutationOptions(agentId, activeSlug, queryClient)');
		expect(source).toContain('deleteAppMutationOptions(agentId, activeSlug, queryClient)');
		expect(source).toContain('buildAppRegistration(createDraft)');
		expect(source).toContain('buildAppUpdate(app, editDraft)');
	});

	it('exposes sharing, healthcheck, display, grouping, visibility, open-mode, and enablement fields', () => {
		for (const field of [
			'name="display_name"',
			'name="icon"',
			'name="share_level"',
			'name="healthcheck_url"',
			'name="healthcheck_interval_ms"',
			'name="healthcheck_threshold"',
			'name="group"',
			'name="hidden"',
			'name="tooltip"',
			'name="open_in"',
			'name="enabled"',
		]) {
			expect(source).toContain(field);
		}
		expect(source).toContain('Template sharing cap:');
		expect(source).toContain('templateByIdQueryOptions(templateId)');
	});

	it('keeps loading, error, forbidden, and empty states accessible', () => {
		expect(source).toContain('Loading apps…');
		expect(source).toContain('Loading app details…');
		expect(source).toContain('No apps registered');
		expect(source).toContain('Workspace read permission is required to list apps.');
		expect(source).toContain('Apps unavailable:');
		expect(source).toContain('App details unavailable');
		expect(source).toContain('role="status"');
		expect(source).toContain('role="alert"');
	});

	it('disables writes and explains read-only RBAC instead of hiding the server gate', () => {
		expect(source).toContain('canManageWorkspaceApps(canUpdate)');
		expect(source).toContain('Read-only access.');
		expect(source).toContain('disabled={!canManage || busy}');
		expect(source).toContain('workspace Update on every write');
	});

	it('requires exact-slug confirmation before delete and keeps API errors visible', () => {
		expect(source).toContain('bind:open={deleteOpen}');
		expect(source).toContain('deleteName === app.slug');
		expect(source).toContain('Type the app slug');
		expect(source).toContain('Confirm delete');
		expect(source).toContain('Delete failed: {deleteError}');
		expect(source).toContain('appManagementErrorMessage');
	});
});
