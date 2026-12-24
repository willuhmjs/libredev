import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');

describe('fleet build-update monitoring page', () => {
	it('gates the view on the workspace-read permission check and follows the stream', () => {
		expect(page).toContain('fleetWatchPermissionQueryOptions()');
		expect(page).toContain('followFleetBuildUpdates(queryClient, granted)');
		expect(page).toContain('data-testid="fleet-denied"');
		// Denial copy must state the site-scope requirement honestly.
		expect(page).toContain('Deployment-wide read required');
	});

	it('presents loading, error, empty, live, and degraded-stream states', () => {
		expect(page).toContain('pending={permission.isPending}');
		expect(page).toContain('error={permission.error ?? workspaces.error}');
		expect(page).toContain('empty={builds.length === 0}');
		expect(page).toContain('data-testid="fleet-stream-status"');
		// The honest note when the stream never opened (unmounted route
		// or organization-only grants — the server is the authority).
		expect(page).toContain('data-testid="fleet-stream-note"');
		expect(page).toContain('deployment-wide');
	});

	it('renders frames replace-by-build-id through the shared parser', () => {
		expect(page).toContain('subscribeFleetBuildRows');
		expect(page).toContain('{#each builds as row (row.buildId)}');
		expect(page).toContain('row.workspaceName');
		expect(page).toContain('row.jobStatus');
	});

	it('invalidates the shared workspace cache on refresh', () => {
		expect(page).toContain('invalidateWorkspaceQueries(queryClient)');
		expect(page).toContain('onRetry={refresh}');
	});

	it('stops following the stream on teardown', () => {
		expect(page).toContain('followFleetBuildUpdates(queryClient, false)');
	});
});
