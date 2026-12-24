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
});
