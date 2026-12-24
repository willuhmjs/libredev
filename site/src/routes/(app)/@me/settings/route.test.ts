import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const layout = readFileSync(new URL('./+layout.svelte', import.meta.url), 'utf8');
const compactLayout = layout.replace(/\s+/g, ' ');

/** Pin the shared settings-navigation contract without requiring a browser runner. */
describe('user settings navigation', () => {
	it('exposes Schedule and Notifications with their labels and hrefs', () => {
		expect(compactLayout).toContain(
			"{ label: 'Schedule', href: '/@me/settings/schedule' },"
		);
		expect(compactLayout).toContain(
			"{ label: 'Notifications', href: '/@me/settings/notifications' },"
		);
		expect(layout).toContain('href={resolve(section.href)}');
		expect(layout).toContain('{section.label}');
	});

	it('preserves exact current-page styling for every settings section', () => {
		expect(layout).toContain('const current = $derived($page.url.pathname);');
		expect(layout).toContain('current === section.href');
		expect(layout).toContain("'bg-action-subtle text-content font-medium'");
		expect(layout).toContain('{#each SECTIONS as section (section.href)}');
	});

	it('keeps settings entries as native keyboard-navigable links', () => {
		expect(layout).toContain('aria-label="Settings"');
		expect(layout).toContain('<a');
		expect(layout).toContain('href={resolve(section.href)}');
		expect(layout).not.toContain('tabindex={-1}');
	});
});
