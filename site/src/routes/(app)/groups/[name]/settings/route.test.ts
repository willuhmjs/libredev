import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');

describe('group settings administration workflows', () => {
	it('wires identity and icon editing plus quota editing and clearing', () => {
		expect(page).toContain('groupIdentityPatch');
		expect(page).toContain('name="icon-url"');
		expect(page).toContain('quotaAllowancePatch');
		expect(page).toContain('Clear allowance');
		expect(page).toContain('updateGroupMutationOptions');
	});

	it('uses full-set member replacement for add and remove workflows', () => {
		expect(page).toContain('replaceGroupMembersMutationOptions');
		expect(page).toContain('addGroupMemberId');
		expect(page).toContain('removeGroupMemberId');
		expect(page).toContain('replaceGroupMemberIds(users)');
		expect(page).toContain('users: replaceGroupMemberIds(users)');
	});

	it('requires an accessible delete confirmation and surfaces delete errors', () => {
		expect(page).toContain('bind:open={deleteOpen}');
		expect(page).toContain('title="Delete group?"');
		expect(page).toContain('async function confirmDelete()');
		expect(page).toContain('deleteError');
		expect(page).toContain('role="alert"');
	});

	it('disables controls and explains forbidden/read-only states', () => {
		expect(page).toContain('updateDenied');
		expect(page).toContain('disabled={updateDenied');
		expect(page).toContain('deleteDenied');
		expect(page).toContain('read-only access');
	});

	it('shows saved states, invalidation, and API validation errors', () => {
		expect(page).toContain('Identity saved.');
		expect(page).toContain('Quota saved.');
		expect(page).toContain('Membership saved.');
		expect(page).toContain('invalidateQueries');
		expect(page).toContain('error instanceof ApiError');
		expect(page).toContain('error.validations?.[0]');
	});

	it('uses strict canonical organization resolution instead of first-match aliases', () => {
		expect(page).toContain('resolveGroupName(groupList, name, resolutionOrganizationId');
		expect(page).toContain('groupsQueryOptions(organizationResolving ? undefined : organizationId)');
		expect(page).toContain('groupMutationTarget(groupResolution)');
		expect(page).not.toContain('item.display_name === name');
		expect(page).not.toContain('groupList.find');
	});

	it('guards identity, quota, membership, and delete mutations with the verified target', () => {
		for (const mutation of [
			'updateIdentity.mutateAsync',
			'updateQuota.mutateAsync',
			'replaceMembers.mutateAsync',
			'removeGroup.mutateAsync',
		]) {
			const callAt = page.indexOf(mutation);
			expect(callAt).toBeGreaterThan(-1);
			const guardAt = page.lastIndexOf('groupMutationTarget(groupResolution', callAt);
			expect(guardAt).toBeGreaterThan(-1);
			expect(page.slice(guardAt, callAt)).toContain('if (!current');
		}
		// The async add-member path revalidates its expected row before PUT.
		expect(page).toContain('groupMutationTarget(groupResolution, expected)');
		expect(page).toContain('groupMutationTarget(groupResolution, deleteTarget)');
		expect(page).toContain('groupIdentityPatch(current,');
		expect(page).toContain('quotaAllowancePatch(current,');
		expect(page).toContain('if (!current || updateDenied || membershipBusy || !membershipReady)');
		expect(page).toContain('deleteReady');
	});

	it('preserves organization identity on links, renames, and delete navigation', () => {
		expect(page).toContain('withGroupOrganization');
		expect(page).toContain("resolve('/(app)/groups/[name]/settings'");
		expect(page).toContain("resolve('/(app)/groups/[name]'");
		expect(page).toContain('current.organization_id');
	});

	it('renders accessible missing and ambiguous states with mutations disabled', () => {
		expect(page).toContain("groupResolution.status === 'ambiguous'");
		expect(page).toContain('title="Ambiguous group name"');
		expect(page).toContain('title="Group not found"');
		expect(page).toContain('identity, quota, membership, and delete requests are disabled');
		expect(page).toContain('role="alert"');
		expect(page).toContain('organizationResolving');
		expect(page).toContain('Loading organization…');
	});
});
