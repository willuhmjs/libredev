import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function source(path: string): string {
	return readFileSync(new URL(path, import.meta.url), 'utf8');
}

const listPage = source('./+page.svelte');
const workspacePage = source('../@[owner]/[workspace]/+page.svelte');
const workspacesPage = source('../workspaces/+page.svelte');
const newPage = source('./new/+page.svelte');
const builderPage = source('./new/builder/+page.svelte');

/**
 * Entry points into the name-addressed template lane must pin identity:
 * the row a link navigates to is selected by (organization, name) — plus
 * the exact template id whenever the source page already knows it — instead
 * of letting the destination re-guess and land on a same-named template in
 * the wrong organization.
 */
describe('template navigation entry points carry identity', () => {
	it('shows each list row organization and pins it on the row link', () => {
		expect(listPage).toContain('<th class={thClass}>Organization</th>');
		expect(listPage).toContain('withTemplateIdentity(');
		expect(listPage).toContain('tpl.organization_id');
		expect(listPage).toContain('tpl.id');
		// The old identity-free row link must not come back.
		expect(listPage).not.toContain(
			"href={resolve('/(app)/templates/[name]', { name: tpl.name })}"
		);
	});

	it('workspace views link to the template row they were built from', () => {
		for (const page of [workspacePage, workspacesPage]) {
			expect(page).toContain('withTemplateIdentity(');
			// The workspace record carries the exact row: organization AND
			// template id ride along, so the destination asserts identity
			// instead of re-resolving the name.
			expect(page).toContain('ws.organization_id');
			expect(page).toContain('ws.template_id');
			expect(page).not.toContain(
				"href={resolve('/(app)/templates/[name]', { name: ws.template_name })}"
			);
		}
	});

	it('post-creation landings carry the new row organization and id', () => {
		for (const page of [newPage, builderPage]) {
			expect(page).toContain('withTemplateIdentity(');
			expect(page).toContain('template.organization_id');
			expect(page).toContain('template.id');
		}
	});
});
