import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function source(...segments: string[]): string {
	return readFileSync(new URL(segments.join('/'), import.meta.url), 'utf8');
}

const page = source('+page.svelte');
const api = source('../../../../../lib/api/workspaces.ts');
const queries = source('../../../../../lib/api/queries/workspaces.ts');

describe('default workspace schedule bulk-scope UI', () => {
	it('seeds the form from the complete GET document', () => {
		// A saved bulk scope or exclusion list must survive unrelated edits,
		// so initialization reads both fields, not just cron/TTL.
		expect(page).toContain('schedule.apply_to_existing_workspaces ?? false');
		expect(page).toContain('schedule.excluded_workspace_ids ?? []');
		expect(page).toContain('applyToExisting = $state(false)');
		expect(page).toContain('excludedIds = $state<string[]>([])');
		expect(page).toContain('initialTtlMs = schedule.ttl_ms');
		expect(page).toContain('autostopMode = autostopModeForTtl(schedule.ttl_ms)');
	});

	it('provides an accessible tri-state autostop control with distinct policy help', () => {
		expect(page).toContain("let autostopMode = $state<ScheduleTtlMode>('inherit')");
		expect(page).toContain('bind:group={autostopMode}');
		expect(page).toContain('value="inherit"');
		expect(page).toContain('value="disabled"');
		expect(page).toContain('value="enabled"');
		expect(page).toContain('Inherit template policy');
		expect(page).toContain('Explicitly disabled');
		expect(page).toContain('Enabled with a duration');
		expect(page).toContain('aria-describedby="autostop-help"');
		expect(page).toContain('id="autostop-help"');
		expect(page).toContain("disabled={autostopMode !== 'enabled'}");
		expect(page).toContain('leaves unchanged inheritance');
		expect(page).toContain('stores a zero TTL instead of inheriting');
	});

	it('submits bulk fields through one atomic PUT and TTL through the sparse contract', () => {
		expect(page).toContain('const input: UpdateUserDefaultScheduleRequest');
		expect(page).toContain('...buildScheduleTtlUpdate(autostopMode, ttlHours, initialTtlMs)');
		expect(page).toContain('apply_to_existing_workspaces: applyToExisting');
		expect(page).toContain('excluded_workspace_ids: [...excludedIds]');
		expect(page).toContain('await saveDefault.mutateAsync(input)');
		expect(page).toContain('initialTtlMs = saved.ttl_ms');
		expect(page).not.toContain('ttl_ms: scheduleTtlMs(autostopEnabled');
		// Both forms submit exactly once: no per-workspace fan-out anywhere
		// in the page. The server's bulk pass is the only apply mechanism.
		expect(page.match(/mutateAsync/g)).toHaveLength(2);
		expect(page).not.toContain('updateWorkspaceScheduling');
		expect(page).not.toContain('setWorkspaceDormancy');
		expect(page).not.toContain('/scheduling');
		expect(page).not.toContain('listWorkspaces(');
	});

	it('keeps the PUT wire helper a single request with sparse semantics', () => {
		expect(api).toContain('export interface UpdateUserDefaultScheduleRequest');
		expect(api).toContain('schedule: UpdateUserDefaultScheduleRequest');
		expect(queries).toContain('mutationFn: (input: UpdateUserDefaultScheduleRequest)');
		// One api() call, one PUT; the merge contract is documented for
		// clients that omit fields.
		const put = api.slice(api.indexOf('export function updateUserDefaultSchedule'));
		expect(put).toContain("method: 'PUT'");
		expect(put.slice(0, put.indexOf('\n}')).match(/await api|return api/g)).toHaveLength(1);
	});

	it('loads the complete owner-scoped workspace set for the exclusion selector', () => {
		expect(page).toContain('allWorkspacesQueryOptions()');
		expect(queries).toContain("queryFn: () => listAllWorkspaces({ owner: 'me' })");
		expect(queries).toContain("[...workspaceKeys.list(), 'all', 'owner', 'me']");
		expect(api).toContain('export async function listAllWorkspaces');
		expect(api).toContain('const seenCursors = new Set<string>()');
		expect(api).toContain('seenCursors.has(nextCursor)');
		expect(api).toContain('refusing to return an incomplete workspace list');
		// Prebuild pool members are outside the server's bulk scope.
		expect(page).toContain('!workspace.is_prebuild');
	});

	it('provides an accessible apply-to-existing control and exclusion selector', () => {
		expect(page).toContain(
			'<legend class="text-content px-1 text-sm font-semibold">Existing workspaces</legend>'
		);
		expect(page).toContain('id="apply-to-existing"');
		expect(page).toContain('for="apply-to-existing"');
		expect(page).toContain('aria-describedby="apply-to-existing-help"');
		expect(page).toContain('Apply to my existing workspaces');
		expect(page).toContain('data-testid="schedule-exclusion-fieldset"');
		expect(page).toContain('data-testid="schedule-exclusion-option"');
		// Organization and owner identity ride each option because owned
		// workspaces can live in different organizations.
		expect(page).toContain('@{workspace.owner.username}');
		expect(page).toContain('organization {workspace.organization_id}');
	});

	it('has honest loading, error, and empty states for the workspace list', () => {
		expect(page).toContain('role="status">');
		expect(page).toContain('Loading your workspaces…');
		expect(page).toContain(
			'Could not load your workspace list, so exclusions cannot be changed right now.'
		);
		expect(page).toContain('Your saved exclusions are kept and still apply.');
		expect(page).toContain('You have no workspaces to exclude.');
	});

	it('preserves exclusions the list cannot name instead of dropping them', () => {
		expect(page).toContain('unavailableExcludedIds');
		expect(page).toContain('data-testid="schedule-exclusion-unavailable"');
		expect(page).toContain('They are kept on every save until you clear them here.');
	});

	it('validates malformed ids and the all-excluded scope before saving', () => {
		expect(page).toContain('malformedWorkspaceIds(excludedIds)');
		expect(page).toContain('is not a valid workspace id');
		expect(api).toContain('export function malformedWorkspaceIds');
		expect(api).toContain('export const WORKSPACE_ID_PATTERN');
		// An all-excluded bulk scope would silently apply to nothing.
		expect(page).toContain('allWorkspacesExcluded');
		expect(page).toContain('Every workspace is excluded');
	});

	it('reports the saved scope in the success message', () => {
		expect(page).toContain(
			'Default workspace schedule saved. Your existing workspaces now use it; excluded workspaces kept their schedule.'
		);
		expect(page).toContain('Default workspace schedule saved. New workspaces will use it.');
	});
});
