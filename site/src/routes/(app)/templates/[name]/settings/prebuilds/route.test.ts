import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');

/**
 * Source-level contracts for the "Invalidate all active presets" control.
 * The server owns the atomic sweep (locked template, version-bound stamp,
 * audit + outbox in one transaction); the page's job is the confirm gate,
 * honest result projection, and cache invalidation — pinned here exactly as
 * the tokens route lane pins its page.
 */
describe('bulk active-version preset invalidation control', () => {
	it('is wired through the dedicated mutation options, once per click', () => {
		expect(page).toContain('invalidateActiveVersionPresetsMutationOptions');
		expect(page).toContain('const invalidateAll = createMutation');
		expect(page).toContain('if (invalidateAll.isPending) return;');
		expect(page).toContain('await invalidateAll.mutateAsync()');
	});

	it('requires an explicit, accessible confirmation before stamping', () => {
		// The trigger arms a confirmation group; nothing posts until Confirm.
		expect(page).toContain('Invalidate all active presets');
		expect(page).toContain('confirmingBulkInvalidate = true');
		expect(page).toContain('Confirm invalidation');
		expect(page).toContain('role="group"');
		expect(page).toContain('aria-label="Confirm invalidating every active-version preset"');
		// The trigger is disabled without an active version (server would 409).
		expect(page).toContain('disabled={!hasActiveVersion || invalidateAll.isPending}');
	});

	it('projects pending, error, empty, and success states', () => {
		// Pending: the confirm button loads and the group narrates the sweep.
		expect(page).toContain('loading={invalidateAll.isPending}');
		expect(page).toContain("'Stamping every active-version preset…'");
		// Error: inline alert, and the message says nothing was stamped.
		expect(page).toContain('{#if bulkInvalidateError}');
		expect(page).toContain("role=\"alert\">{bulkInvalidateError}</p>");
		expect(page).toContain('nothing was stamped');
		// Success: counts the stamped presets from the response itself.
		expect(page).toContain('bulkInvalidateResult.preset_ids.length');
		expect(page).toContain(
			'Stamped {bulkInvalidateResult.preset_ids.length}'
		);
		expect(page).toContain('bulkInvalidateResult.invalidated_at');
		// Empty: the successful empty sweep is stated, not treated as failure.
		expect(page).toContain('The active version carries no presets');
		expect(page).toContain(
			"The active version carries no presets — the sweep succeeded and stamped nothing."
		);
	});

	it('invalidates the prebuild cache only after a committed sweep', () => {
		const handler = page.slice(
			page.indexOf('async function runInvalidateAll'),
			page.indexOf('async function toggleReconciliation')
		);
		expect(handler).toContain(
			'await queryClient.invalidateQueries({ queryKey: prebuildKeys.all })'
		);
		// The invalidation rides the success path only (after mutateAsync).
		const success = handler.indexOf('bulkInvalidateResult = await invalidateAll.mutateAsync()');
		const invalidate = handler.indexOf('invalidateQueries');
		const catchAt = handler.indexOf('catch (error)');
		expect(success).toBeGreaterThan(-1);
		expect(invalidate).toBeGreaterThan(success);
		expect(invalidate).toBeLessThan(catchAt);
	});

	it('states the reconciler contract without a client-side drain loop', () => {
		// Draining is delegated to the level-triggered sweep; no per-preset
		// loop over preset ids here.
		expect(page).toContain('reconciliation pass drains each pool');
		expect(page).toContain('claimed workspaces are never touched');
		expect(page).not.toMatch(/preset_ids\.forEach|for .*preset_ids/);
	});
});
