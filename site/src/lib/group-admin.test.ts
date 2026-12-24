import { describe, expect, it } from 'vitest';
import {
	addGroupMemberId,
	groupIdentityPatch,
	parseQuotaAllowance,
	quotaAllowancePatch,
	removeGroupMemberId,
	replaceGroupMemberIds,
	userBelongsToOrganization,
} from './group-admin';

const group = {
	name: 'platform',
	display_name: 'Platform',
	avatar_url: 'https://example.com/old.png',
	quota_allowance_credits: 2,
};

describe('group identity administration', () => {
	it('edits the display name and icon without sending unchanged fields', () => {
		expect(
			groupIdentityPatch(group, {
				name: 'platform',
				displayName: 'Platform Engineering',
				avatarUrl: 'https://example.com/new.png',
			})
		).toEqual({
			display_name: 'Platform Engineering',
			avatar_url: 'https://example.com/new.png',
		});
	});

	it('edits the slug and clears optional identity fields', () => {
		expect(
			groupIdentityPatch(group, {
				name: 'platform-ops',
				displayName: '',
				avatarUrl: '',
			})
		).toEqual({ name: 'platform-ops', display_name: '', avatar_url: '' });
	});
});

describe('group quota administration', () => {
	it('edits a credit allowance and preserves zero as an explicit value', () => {
		expect(quotaAllowancePatch(group, '7')).toEqual({ quota_allowance_credits: 7 });
		expect(quotaAllowancePatch({ quota_allowance_credits: 2 }, '0')).toEqual({
			quota_allowance_credits: 0,
		});
	});

	it('clears with an explicit null and omits an unchanged allowance', () => {
		expect(quotaAllowancePatch(group, '')).toEqual({ quota_allowance_credits: null });
		expect(quotaAllowancePatch(group, '2')).toEqual({});
		expect(parseQuotaAllowance('')).toEqual({ value: null, error: null });
	});

	it('rejects fractional, negative, and unsafe allowances', () => {
		for (const value of ['-1', '1.5', 'not-a-number', '9007199254740992']) {
			expect(parseQuotaAllowance(value).error).toBeTruthy();
			expect(quotaAllowancePatch(group, value)).toEqual({});
		}
	});
});

describe('group membership administration', () => {
	it('adds a member while retaining the existing set', () => {
		expect(addGroupMemberId(['user-a'], 'user-b')).toEqual(['user-a', 'user-b']);
		expect(addGroupMemberId(['user-a'], 'user-a')).toEqual(['user-a']);
	});

	it('removes one member without dropping the others', () => {
		expect(removeGroupMemberId(['user-a', 'user-b', 'user-c'], 'user-b')).toEqual([
			'user-a',
			'user-c',
		]);
	});

	it('normalizes a complete replacement set and removes duplicates', () => {
		expect(replaceGroupMemberIds(['user-b', 'user-a', 'user-b'])).toEqual(['user-b', 'user-a']);
		expect(replaceGroupMemberIds([])).toEqual([]);
	});

	it('keeps organization membership checks explicit', () => {
		expect(userBelongsToOrganization({ organization_ids: ['org-a'] }, 'org-a')).toBe(true);
		expect(userBelongsToOrganization({ organization_ids: ['org-b'] }, 'org-a')).toBe(false);
	});
});
