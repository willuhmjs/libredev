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

	it('resolves one canonical name in the active organization, never a display alias', () => {
		expect(page).toContain('resolveGroupName(groupList, name, resolutionOrganizationId');
		expect(page).toContain('groupsQueryOptions(organizationResolving ? undefined : organizationId)');
		expect(page).toContain('groupMutationTarget(groupResolution)');
		expect(page).not.toContain('item.display_name === name');
		expect(page).not.toContain('groupList.find');
	});

	it('keeps organization identity on settings links', () => {
		expect(page).toContain('withGroupOrganization');
		expect(page).toContain("resolve('/(app)/groups/[name]/settings'");
		expect(page).toContain('group.organization_id');
	});

	it('renders accessible missing and ambiguous states without selecting a row', () => {
		expect(page).toContain("groupResolution.status === 'ambiguous'");
		expect(page).toContain('title="Ambiguous group name"');
		expect(page).toContain('title="Group not found"');
		expect(page).toContain('role="alert"');
		expect(page).toContain('role="status"');
		expect(page).toContain('organizationResolving');
		expect(page).toContain('Loading organization…');
	});
});
