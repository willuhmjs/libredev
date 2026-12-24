import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function source(...segments: string[]): string {
	return readFileSync(new URL(`./${segments.join('/')}`, import.meta.url), 'utf8');
}

/** Pin the executable settings contract without requiring a browser runner. */
describe('user Dotfiles settings route', () => {
	const page = source('+page.svelte');
	const layout = readFileSync(new URL('../+layout.svelte', import.meta.url), 'utf8');

	it('exposes repository and optional branch configuration', () => {
		expect(page).toContain('dotfilesQueryOptions()');
		expect(page).toContain('updateDotfilesMutationOptions()');
		expect(page).toContain('for="dotfiles-repository"');
		expect(page).toContain('for="dotfiles-branch"');
		expect(page).toContain('bind:value={repository}');
		expect(page).toContain('bind:value={branch}');
		expect(page).toContain('Save configuration');
	});

	it('shows last-success state with an accessible status region', () => {
		expect(page).toContain("settings.data.status === 'success'");
		expect(page).toContain('Last dotfiles update succeeded');
		expect(page).toContain('last_success_at');
		expect(page).toContain('role="status"');
	});

	it('shows last-failure state and the persisted error', () => {
		expect(page).toContain("settings.data.status === 'failure'");
		expect(page).toContain('Last dotfiles update failed');
		expect(page).toContain('settings.data.last_error');
		expect(page).toContain('role="alert"');
	});

	it('lists conflict destinations and .bak preservation accessibly', () => {
		expect(page).toContain('Symlink conflicts and backups');
		expect(page).toContain('settings.data.conflicts');
		expect(page).toContain('conflict.backup');
		expect(page).toContain('.bak');
		expect(page).toContain('aria-labelledby="dotfiles-conflicts-title"');
	});

	it('provides accessible install and recovery instructions', () => {
		expect(page).toContain('Install and recovery instructions');
		expect(page).toContain('settings.data.instructions');
		expect(page).toContain('aria-labelledby="dotfiles-install-instructions-title"');
		expect(page).toContain('<ol');
		expect(page).toContain('libredev dotfiles --status --json');
	});

	it('is discoverable from settings navigation', () => {
		expect(layout).toContain("{ label: 'Dotfiles', href: '/@me/settings/dotfiles' }");
	});
});
