import { describe, expect, it, vi } from 'vitest';

// The node test environment cannot load the svelte-query barrel's components.
vi.mock('@tanstack/svelte-query', () => ({ queryOptions: (options: unknown) => options }));

const {
	groupDetailQueryOptions,
	groupKeys,
	groupMembersQueryOptions,
	groupsQueryOptions,
	quotaKeys,
	quotasQueryOptions,
} = await import('./directories');

describe('group query administration keys', () => {
	it('isolates detail and membership caches by organization and group', () => {
		expect(groupKeys.detail('org-a', 'group-a')).not.toEqual(groupKeys.detail('org-b', 'group-a'));
		expect(groupKeys.members('org-a', 'group-a')).not.toEqual(
			groupKeys.members('org-a', 'group-b')
		);
		expect(groupsQueryOptions('org-a').queryKey).toEqual(['groups', 'org-a']);
		expect(quotasQueryOptions('org-a').queryKey).toEqual(quotaKeys.list('org-a'));
	});

	it('does not fetch detail or members without an organization and group', () => {
		expect(groupDetailQueryOptions(undefined, 'group-a').enabled).toBe(false);
		expect(groupDetailQueryOptions('org-a', undefined).enabled).toBe(false);
		expect(groupMembersQueryOptions(undefined, 'group-a').enabled).toBe(false);
		expect(groupMembersQueryOptions('org-a', undefined).enabled).toBe(false);
		expect(groupMembersQueryOptions('org-a', 'group-a').enabled).toBe(true);
	});
});
