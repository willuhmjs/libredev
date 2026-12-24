import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/**
 * Route contract tests for `(app)/system/health`. The page is a Svelte
 * source and the suite runs in the node environment, so these tests pin
 * its executable contract: the report and the mute settings both flow
 * through the api/query layer, the mute switches render accessibly, writes
 * stay gated on the deployment update grant, and the save surface keeps
 * its loading/error/saved states. Behavioural coverage of the endpoints
 * themselves lives in the Rust suites (tests/health.rs).
 */

function source(...segments: string[]): string {
	return readFileSync(new URL(`./${segments.join('/')}`, import.meta.url), 'utf8');
}

/** Strip comments so only executable code can pin the contract. */
function executable(text: string): string {
	return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
}

describe('system health route', () => {
	const page = source('+page.svelte');
	const code = executable(page);

	it('drives the report and mute surfaces through the query layer', () => {
		expect(code).toContain('healthQueryOptions');
		expect(code).toContain('healthSettingsQueryOptions');
		expect(code).toContain('updateHealthSettingsMutationOptions');
		expect(code).toContain('createMutation');
	});

	it('invalidates both the mute list and the report after a save', () => {
		expect(code).toContain('metaKeys.healthSettings()');
		expect(code).toContain('metaKeys.health()');
		expect(code).toContain('invalidateQueries');
	});

	it('renders an accessible switch per mutable section', () => {
		expect(page).toContain('role="switch"');
		expect(page).toContain('aria-checked={muted}');
		expect(page).toContain('aria-label="Mute {section} health warnings"');
		// Every reported section is mutable, and a persisted mute whose
		// section fell out of the report stays unmutable.
		expect(code).toContain('muteRows');
		expect(code).toContain('dismissed.filter');
	});

	it('gates writes on the deployment update permission', () => {
		expect(code).toContain("{ action: 'update', resource: 'deployment' }");
		expect(code).toContain('disabled={!allowed || mute.isPending}');
		expect(page).toMatch(/deployment update permission/i);
	});

	it('keeps the loading, error, and saved states for the mute controls', () => {
		// Settings load states.
		expect(page).toContain('Loading mute settings');
		expect(page).toContain('settings.isError');
		// Save states driven by the mutation.
		expect(code).toContain("mute.isPending ? 'saving'");
		expect(page).toContain('Saving mute settings');
		expect(page).toContain('Mute settings saved');
		expect(page).toContain('Save failed:');
		// Every state announces itself to assistive tech.
		const statusAlerts = page.match(/role="(status|alert)"/g) ?? [];
		expect(statusAlerts.length).toBeGreaterThanOrEqual(4);
	});

	it('dropped the mute-unavailable placeholder', () => {
		expect(page).not.toContain('Health mute controls unavailable');
		expect(page).not.toContain('health-settings query and mutation factory are required');
	});

	it('keeps honest copy about what muting does', () => {
		expect(page).toMatch(/Checks keep/);
		expect(page).toMatch(/unmuting restores/i);
	});

	it('re-runs the probes through the api layer with loading/error/success states', () => {
		// The manual retest rides the shared api client (force query verb),
		// and its response feeds the same cache slot as the polling query.
		expect(code).toContain('getHealthReport(true)');
		expect(code).toContain('queryClient.setQueryData(metaKeys.health(), report)');
		expect(page).toContain('Re-run checks');
		expect(page).toContain('Re-running health checks');
		expect(page).toContain('Re-run failed:');
		expect(page).toContain('Check results refreshed.');
	});

	it('renders the access-surface probe summaries from the section payloads', () => {
		// Both sections flow through the typed extractors, never raw JSON.
		expect(code).toContain('websocketProbeSummary(section)');
		expect(code).toContain('accessUrlProbeSummary(section)');
		expect(page).toContain('aria-label="WebSocket echo probe result"');
		expect(page).toContain('aria-label="Access URL probe result"');
		// Failure rendering keeps the stable code visible.
		expect(page).toContain('{row.ws.failure.code}');
		expect(page).toContain('{row.au.failure.code}');
	});

	it('discloses the runtime profiling surface with an accessible link', () => {
		// The catalog link is a real anchor (a browser session authenticates
		// it with its own cookie), and the CLI workflow is spelled out as
		// commands, with the deployment grants named honestly.
		expect(page).toContain('Runtime profiling');
		expect(page).toMatch(/href="\/api\/v1\/debug\/profile"/);
		expect(page).toMatch(/>profile catalog endpoint<\/a/);
		expect(page).toContain('libredev debug profile --list');
		expect(page).toContain('libredev debug profile cpu');
		expect(page).toMatch(/deployment read permission/);
		expect(page).toMatch(/deployment update permission/);
	});
});
