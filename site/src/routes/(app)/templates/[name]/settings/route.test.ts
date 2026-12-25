import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { templateDeleteConfirmationMatches } from '$lib/template-settings';

const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');

/**
 * Source-level contracts for the lifecycle-policy card on the template
 * settings page. The editor writes the five policy keys through the same
 * sparse PATCH contract as the general form but on its own mutation; the
 * card's job is honest state reporting (loading/error/empty on the schedule
 * contract read), zero-means-disabled help, and cache invalidation — pinned
 * here exactly as the prebuilds route lane pins its page.
 */
describe('template lifecycle-policy editor', () => {
	it('runs on its own mutation over the shared PATCH options, guarded once per click', () => {
		expect(page).toContain('const savePolicies = createMutation');
		expect(page).toContain('updateTemplateMutationOptions(templateId)');
		expect(page).toContain('buildTemplatePoliciesUpdate(policyForm, record)');
		expect(page).toContain('await savePolicies.mutateAsync(patch)');
		expect(page).toContain('loading={savePolicies.isPending}');
	});

	it('reads the schedule contract and renders loading, error, and empty states', () => {
		expect(page).toContain('templateScheduleQueryOptions(templateId)');
		expect(page).toContain('policyStatusFromSchedule(schedule.data)');
		expect(page).toContain('{:else if schedule.isPending}');
		expect(page).toContain('Loading current values…');
		expect(page).toContain('{:else if schedule.isError}');
		expect(page).toContain('Current values unavailable');
		expect(page).toContain('predates the lifecycle-policy columns');
	});

	it('refuses to send an empty or malformed merge document', () => {
		expect(page).toContain("'No changes to save.'");
		// Build errors (negative/decimal input) surface inline before any I/O.
		expect(page).toContain('policyError = error instanceof Error ? error.message');
		expect(page).toContain('disabled={!canSavePolicies}');
	});

	it('explains zero as the explicit disabled value per field', () => {
		expect(page).toContain("policyForm[field].trim() === '0'");
		expect(page).toContain('POLICY_FIELD_META[field].disabledLabel');
		expect(page).toContain('POLICY_FIELD_META[field].help');
	});

	it('invalidates the shared template cache (row and schedule) after a save', () => {
		// The schedule key lives under templateKeys.all, so this one
		// invalidation refreshes both the row and the schedule view.
		expect(page).toContain(
			'await queryClient.invalidateQueries({ queryKey: templateKeys.all })'
		);
		expect(page).toContain('policyForm = templatePoliciesForm(updated)');
	});

	it('states the honest propagation semantics after a successful save', () => {
		expect(page).toContain('policiesSavedNotice()');
	});

	it('states owner-role-only running cancellation and the pending exception', () => {
		expect(page).toContain('ONLY the deployment owner role overrides the running-job restriction');
		expect(page).toContain('Workspace ownership alone does not');
		expect(page).toContain('pending-job cancellation remains exempt');
		expect(page).not.toContain('owners and pending-job cancellation are unaffected');
	});
});

/**
 * The browser-only connection policy checkbox (deployment-connection-policies
 * lane). The pure form/patch semantics live in `template-settings.test.ts`;
 * this pins the page wiring: the checkbox binds the form field, and the
 * help text states both honest semantics — the browser plane stays, and
 * saved values apply to existing workspaces at their next attempt.
 */
describe('template browser-only connection checkbox', () => {
	it('binds the browser_only form field', () => {
		expect(page).toContain('bind:checked={form.browser_only}');
		expect(page).toContain('Browser-only connections');
	});

	it('states the preserved browser plane and the live propagation', () => {
		expect(page).toContain('The dashboard in a browser');
		expect(page).toContain('apply to existing workspaces at their next');
		expect(page).toContain('deployment configured browser-only refuses');
	});
});

describe('template delete confirmation dialog', () => {
	it('declares deleteOpen as accessible component state, not as commented-out code', () => {
		expect(page).toMatch(/^\s*let deleteOpen = \$state\(false\);$/m);
		expect(page).not.toMatch(/\/\/[^\n]*let deleteOpen = \$state/);
		expect(page).toContain('<Dialog bind:open={deleteOpen}');
	});

	it('preserves open, cancel, confirmation, and workspace-conflict interactions', () => {
		expect(page).toMatch(
			/function openDeleteDialog\(\) \{\s*deleteName = '';\s*forcedDelete = false;\s*deleteOpen = true;\s*\}/
		);
		expect(page).toContain('onclick={() => (deleteOpen = false)}');
		expect(page).toContain('if (!deleteConfirmed) return;');
		expect(page).toMatch(
			/await remove\.mutateAsync\(\{ force: forcedDelete \}\);\s*deleteOpen = false;/
		);
		expect(page).toContain('bind:value={deleteName}');
		expect(page).toContain('bind:checked={forcedDelete}');
		expect(page).toContain('disabled={!deleteConfirmed || (deleteBlocked && !forcedDelete)}');
		expect(page).toContain('Delete failed: {deleteError}');
	});

	// This is the real predicate only; Node SSR cannot fire the page's local
	// deleteOpen open/cancel/confirm handlers (see the gate-153 handoff report).
	it('executes the exact-name confirmation gate used by the resolved template', () => {
		const resolvedName = 'coder';
		expect(templateDeleteConfirmationMatches('', resolvedName)).toBe(false);
		expect(templateDeleteConfirmationMatches('Coder', resolvedName)).toBe(false);
		expect(templateDeleteConfirmationMatches(' coder', resolvedName)).toBe(false);
		expect(templateDeleteConfirmationMatches('coder', resolvedName)).toBe(true);
		expect(templateDeleteConfirmationMatches('coder', undefined)).toBe(false);
	});
});
