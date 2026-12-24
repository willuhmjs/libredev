import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const layout = readFileSync(new URL('../+layout.svelte', import.meta.url), 'utf8');
const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');

describe('template documentation route', () => {
	it('adds a Docs tab to the shared template navigation', () => {
		expect(layout).toContain("label: 'Docs'");
		expect(layout).toContain("'/(app)/templates/[name]/docs'");
	});

	it('uses organization-scoped identity plus read-only version queries to select the active README', () => {
		// The strict by-name lookup now arrives through the identity
		// composable (`identity.byName()` → `templateByNameQueryOptions`),
		// so a README is never rendered from a same-named template in
		// another organization.
		expect(page).toContain('useTemplateIdentity');
		expect(page).toContain('identity.byName()');
		expect(page).toContain('templateVersionsQueryOptions');
		expect(page).toContain('findActiveTemplateVersion');
		expect(page).toContain('active_version_id');
		expect(page).toContain('activeVersion.readme');
	});

	it('does not require template-manage permission or the manage-only source endpoint', () => {
		for (const source of [layout, page]) {
			expect(source).not.toMatch(/canUpdate|canManage|manage permission|template-manage/i);
			expect(source).not.toContain('templateVersionSourceQueryOptions');
			expect(source).not.toContain('getTemplateVersionSource');
		}
	});

	it('handles loading, request errors, no active version, and missing active versions', () => {
		expect(page).toContain('Loading documentation…');
		expect(page).toContain('Documentation unavailable');
		expect(page).toContain('No documentation yet');
		expect(page).toContain('active version could not be found');
	});
});
