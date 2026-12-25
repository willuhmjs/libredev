import { describe, expect, it, vi } from 'vitest';
import type { Group } from './api/types.gen';
import {
	addGroupMemberId,
	groupIdentityPatch,
	groupMutationTarget,
	parseQuotaAllowance,
	quotaAllowancePatch,
	removeGroupMemberId,
	replaceGroupMemberIds,
	resolveGroupName,
	userBelongsToOrganization,
	withGroupOrganization,
} from './group-admin';

const group = {
	name: 'platform',
	display_name: 'Platform',
	avatar_url: 'https://example.com/old.png',
	quota_allowance_credits: 2,
};

function routeGroup(
	id: string,
	organizationId: string,
	name: string,
	displayName = ''
): Group {
	return {
		id,
		organization_id: organizationId,
		name,
		display_name: displayName,
		avatar_url: '',
		created_at: '2026-01-01T00:00:00Z',
		updated_at: '2026-01-01T00:00:00Z',
		members_count: 0,
		quota_allowance_credits: null,
		quota_allowance_ms: 0,
		source: 'user',
	};
}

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

describe('canonical group route resolution', () => {
	it('matches only the canonical name, case-insensitively', () => {
		const items = [routeGroup('group-a', 'org-a', 'Platform', 'Platform Engineering')];
		expect(resolveGroupName(items, ' platform ', 'org-a')).toEqual({
			status: 'found',
			group: items[0],
		});
		expect(resolveGroupName(items, 'PLATFORM', 'org-a')).toEqual({
			status: 'found',
			group: items[0],
		});
		expect(resolveGroupName(items, 'Platform Engineering', 'org-a')).toEqual({
			status: 'not-found',
		});
	});

	it('does not use duplicate display names as route aliases', () => {
		const first = routeGroup('group-a', 'org-a', 'a', 'target');
		const second = routeGroup('group-b', 'org-a', 'b', 'target');
		const items = [first, second];
		expect(resolveGroupName(items, 'target', 'org-a')).toEqual({ status: 'not-found' });
		// Canonical routes remain usable even when their display aliases collide.
		expect(resolveGroupName(items, 'a', 'org-a')).toEqual({ status: 'found', group: first });
	});

	it('lets a canonical target win over another row display-name alias', () => {
		// Put the alias first to pin down that list order cannot decide identity.
		const alias = routeGroup('group-a', 'org-a', 'a', 'target');
		const canonical = routeGroup('group-b', 'org-a', 'target', 'Target group');
		expect(resolveGroupName([alias, canonical], 'target', 'org-a')).toEqual({
			status: 'found',
			group: canonical,
		});
	});

	it('fails closed on case-variant canonical duplicates', () => {
		const items = [
			routeGroup('group-a', 'org-a', 'target'),
			routeGroup('group-b', 'org-a', 'TARGET'),
		];
		const resolution = resolveGroupName(items, 'Target', 'org-a');
		expect(resolution.status).toBe('ambiguous');
		if (resolution.status === 'ambiguous') {
			expect(resolution.matches.map((match) => match.id)).toEqual(['group-a', 'group-b']);
		}
		expect(groupMutationTarget(resolution)).toBeNull();
	});

	it('scopes identical canonical names to the active organization when switching', () => {
		const inA = routeGroup('group-a', 'org-a', 'target');
		const inB = routeGroup('group-b', 'org-b', 'target');
		const items = [inA, inB];
		expect(resolveGroupName(items, 'target', 'org-a')).toEqual({
			status: 'found',
			group: inA,
		});
		expect(resolveGroupName(items, 'target', 'org-b')).toEqual({
			status: 'found',
			group: inB,
		});
		expect(resolveGroupName(items, 'target', 'org-c')).toEqual({ status: 'not-found' });
	});

	it('does not resolve without an organization or route name', () => {
		const items = [routeGroup('group-a', 'org-a', 'target')];
		expect(resolveGroupName(items, 'target', '')).toEqual({ status: 'not-found' });
		expect(resolveGroupName(items, '', 'org-a')).toEqual({ status: 'not-found' });
	});
});

describe('verified group mutation targets', () => {
	it('emits no identity, quota, membership, or delete request for an ambiguous route', async () => {
		const resolution = resolveGroupName(
			[
				routeGroup('group-a', 'org-a', 'target'),
				routeGroup('group-b', 'org-a', 'TARGET'),
			],
			'target',
			'org-a'
		);
		const mutateAsync = vi.fn();
		for (const operation of ['identity', 'quota', 'membership', 'delete']) {
			const target = groupMutationTarget(resolution);
			if (target) await mutateAsync({ operation, groupId: target.id });
		}
		expect(mutateAsync).not.toHaveBeenCalled();
	});

	it('retains the verified id for direct ID routes and rejects stale targets', () => {
		const current = routeGroup('group-a', 'org-a', 'target');
		const resolution = resolveGroupName([current], 'TARGET', 'org-a');
		expect(groupMutationTarget(resolution)?.id).toBe('group-a');
		expect(
			groupMutationTarget(resolution, { id: 'group-b', organization_id: 'org-a' })
		).toBeNull();

		const otherOrganization = routeGroup('group-b', 'org-b', 'target');
		const switched = resolveGroupName([otherOrganization], 'target', 'org-b');
		expect(groupMutationTarget(switched, current)).toBeNull();
	});
});

describe('group organization deep links', () => {
	it('carries organization identity on detail and settings links', () => {
		expect(withGroupOrganization('/groups/target', 'org-a')).toBe(
			'/groups/target?organization=org-a'
		);
		expect(withGroupOrganization('/groups/target/settings', 'org-a')).toBe(
			'/groups/target/settings?organization=org-a'
		);
	});

	it('preserves existing query and hash values', () => {
		expect(withGroupOrganization('/groups/target?tab=members#identity', 'org-a')).toBe(
			'/groups/target?tab=members&organization=org-a#identity'
		);
	});

	it('replaces a stale organization when switching and encodes the id', () => {
		expect(withGroupOrganization('/groups/target?organization=org-a', 'org-b')).toBe(
			'/groups/target?organization=org-b'
		);
		expect(withGroupOrganization('/groups/target', 'org & co')).toBe(
			'/groups/target?organization=org+%26+co'
		);
		expect(withGroupOrganization('/groups/target', '')).toBe('/groups/target');
	});
});
