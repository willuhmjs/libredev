import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const list = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');
const create = readFileSync(new URL('./new/+page.svelte', import.meta.url), 'utf8');

describe('group creation navigation identity', () => {
	it('carries the active organization into creation and back', () => {
		expect(list).toContain("withGroupOrganization(resolve('/(app)/groups/new'), orgId)");
		expect(create).toContain(
			"withGroupOrganization(resolve('/(app)/groups'), organizationId)"
		);
	});

	it('lands on the canonical detail route with the created row organization', () => {
		expect(create).toContain('withGroupOrganization');
		expect(create).toContain("resolve('/(app)/groups/[name]', { name: group.name })");
		expect(create).toContain('group.organization_id');
	});
});
