import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');

describe('group detail administration display', () => {
	it('displays identity, icon, quota, and live member rows', () => {
		expect(page).toContain('group.avatar_url');
		expect(page).toContain('group.display_name || group.name');
		expect(page).toContain('group.quota_allowance_credits');
		expect(page).toContain('groupMembersQueryOptions');
		expect(page).toContain('{#each memberRows as user (user.id)}');
	});

	it('has loading, error, and empty membership states instead of a placeholder', () => {
		expect(page).toContain('loadingText="Loading members…"');
		expect(page).toContain('errorTitle="Members unavailable"');
		expect(page).toContain('emptyTitle="No members"');
		expect(page).not.toContain('A group-members query factory is required');
	});
});
