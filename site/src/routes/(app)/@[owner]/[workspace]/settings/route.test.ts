import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function source(...segments: string[]): string {
	return readFileSync(new URL(segments.join('/'), import.meta.url), 'utf8');
}

const general = source('+page.svelte');
const schedule = source('schedule/+page.svelte');

describe('workspace settings controls', () => {
	it('provides an accessible rename field, permission state, and post-rename navigation', () => {
		expect(general).toContain('<label for="workspace-name"');
		expect(general).toContain('id="workspace-name"');
		expect(general).toContain('aria-describedby="workspace-name-help"');
		expect(general).toContain('buildWorkspaceRenameUpdate(name, record.name)');
		expect(general).toContain('record.can_update === false');
		expect(general).toContain('invalidateWorkspaceQueries(queryClient)');
		expect(general).toContain("resolve('/(app)/@[owner]/[workspace]/settings'");
	});

	it('uses labelled existing automatic_updates choices and disables locked/read-only controls', () => {
		expect(schedule).toContain(
			'<legend class="text-content text-sm font-semibold">Automatic updates</legend>'
		);
		expect(schedule).toContain('name="automatic_updates"');
		expect(schedule).toContain('value="never"');
		expect(schedule).toContain('value="always"');
		expect(schedule).toContain('bind:group={automaticUpdates}');
		expect(schedule).toContain('disabled={!canEdit || !updatePolicyAllowed}');
		expect(schedule).toContain(
			'buildAutomaticUpdatesUpdate(schedule.automatic_updates, automaticUpdates'
		);
		expect(schedule).toContain('Automatic updates are locked for this workspace.');
	});

	it('preserves schedule validation and loading/error/saved feedback', () => {
		expect(schedule).toContain('buildScheduleUpdate(');
		expect(schedule).toContain('aria-label="Enable autostart"');
		expect(schedule).toContain('aria-label="Enable autostop"');
		expect(schedule).toContain('role="alert"');
		expect(schedule).toContain('role="status"');
		expect(schedule).toContain('invalidateWorkspaceQueries(queryClient)');
	});
});
