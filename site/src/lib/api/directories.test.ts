import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	createOrganizationGroup,
	deleteGroup,
	getGroup,
	getUserQuota,
	getUserWorkspaceQuota,
	listGroupMembers,
	listOrganizationGroups,
	listOrganizations,
	listQuotaPolicies,
	putQuotaPolicy,
	replaceGroupMembers,
	updateGroup,
} from './directories';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('organization and group creation routes', () => {
	it('unwraps the organizations envelope', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				organizations: [
					{
						id: 'org-id',
						name: 'default',
						display_name: 'Default',
						icon: '',
						description: '',
						is_default: true,
						created_at: '2026-01-01T00:00:00Z',
						updated_at: '2026-01-01T00:00:00Z',
					},
				],
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(listOrganizations()).resolves.toEqual([
			expect.objectContaining({ id: 'org-id', name: 'default' }),
		]);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations');
	});

	it('posts a user-managed group to the selected organization', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse(
				{
					id: 'group-id',
					organization_id: 'org id',
					name: 'platform',
					display_name: 'Platform',
					avatar_url: '',
					source: 'user',
					members_count: 0,
					quota_allowance_credits: 2,
					quota_allowance_ms: 3_600_000,
					created_at: '2026-01-01T00:00:00Z',
					updated_at: '2026-01-01T00:00:00Z',
				},
				201
			)
		);
		vi.stubGlobal('fetch', fetchMock);

		const group = await createOrganizationGroup('org id', {
			name: 'platform',
			display_name: 'Platform',
			quota_allowance_credits: 2,
		});

		expect(group).toMatchObject({ id: 'group-id', source: 'user' });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org%20id/groups');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual({
			name: 'platform',
			display_name: 'Platform',
			quota_allowance_credits: 2,
		});
	});
});

describe('group list envelope', () => {
	it('unwraps the delivered { groups } envelope, not a Page', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				groups: [
					{
						id: 'group-id',
						organization_id: 'org-id',
						name: 'team',
						display_name: 'Team',
						avatar_url: '',
						source: 'user',
						members_count: 3,
						quota_allowance_credits: 4,
						quota_allowance_ms: 86_400_000,
						created_at: '2026-01-01T00:00:00Z',
						updated_at: '2026-01-01T00:00:00Z',
					},
				],
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		const groups = await listOrganizationGroups('org id');
		expect(groups).toHaveLength(1);
		expect(groups[0]).toMatchObject({
			name: 'team',
			quota_allowance_credits: 4,
			quota_allowance_ms: 86_400_000,
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org%20id/groups');
	});
});

describe('quota policy routes (versioned generic credits/day)', () => {
	it('lists the organization policies as a plain array', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([
				{
					owner_id: 'user-id',
					organization_id: 'org-id',
					allowance_credits: 5,
					consumed_credits: 2,
					allowance_ms: 3_600_000,
					consumed_ms: 120_000,
					fence_version: 2,
					updated_at: '2026-01-01T00:00:00Z',
				},
			])
		);
		vi.stubGlobal('fetch', fetchMock);

		const policies = await listQuotaPolicies('org-id');
		expect(policies[0]).toMatchObject({
			owner_id: 'user-id',
			allowance_credits: 5,
			consumed_credits: 2,
			allowance_ms: 3_600_000,
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org-id/quotas');
	});

	it('upserts one owner credit allowance (PUT body names owner_id)', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				owner_id: 'user-id',
				organization_id: 'org-id',
				allowance_credits: 7,
				consumed_credits: 1,
				allowance_ms: 7_200_000,
				consumed_ms: 0,
				fence_version: 3,
				updated_at: '2026-01-02T00:00:00Z',
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		const policy = await putQuotaPolicy('org-id', { owner_id: 'user-id', allowance_credits: 7 });
		expect(policy.allowance_credits).toBe(7);
		expect(policy.consumed_credits).toBe(1);
		expect(policy.allowance_ms).toBe(7_200_000);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org-id/quotas');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('PUT');
		expect(JSON.parse(String(init?.body))).toEqual({
			owner_id: 'user-id',
			allowance_credits: 7,
		});
	});

	it('reads the per-user quota with the required organization query', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ allowance_credits: 1, consumed_credits: 0, allowance_ms: 999, consumed_ms: 0 })
		);
		vi.stubGlobal('fetch', fetchMock);

		await getUserQuota('alice', 'org-id');
		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.pathname).toBe('/api/v1/users/alice/quota');
		expect(url.searchParams.get('organization_id')).toBe('org-id');
	});

	it('reads the workspace latest-build credit ledger rows', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([
				{
					workspace_id: 'ws-id',
					allowance_credits: 10,
					consumed_credits: 4,
					cost_known: true,
					allowance_ms: 999,
					consumed_ms: 4,
				},
			])
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(getUserWorkspaceQuota('user id', 'org id')).resolves.toEqual([
			{
				workspace_id: 'ws-id',
				allowance_credits: 10,
				consumed_credits: 4,
				cost_known: true,
				allowance_ms: 999,
				consumed_ms: 4,
			},
		]);
		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.pathname).toBe('/api/v1/users/user%20id/workspace-quota');
		expect(url.searchParams.get('organization_id')).toBe('org id');
	});
});

describe('group administration routes', () => {
	it('reads a group and its full member payloads', async () => {
		const fetchMock = vi.fn<Fetch>(async (input) => {
			if (String(input).endsWith('/members')) {
				return jsonResponse({ users: [{ id: 'user-a', username: 'alice' }] });
			}
			return jsonResponse({ id: 'group-a', name: 'platform' });
		});
		vi.stubGlobal('fetch', fetchMock);

		await expect(getGroup('group a')).resolves.toMatchObject({ id: 'group-a' });
		await expect(listGroupMembers('group a')).resolves.toEqual([
			{ id: 'user-a', username: 'alice' },
		]);
		expect(fetchMock.mock.calls.map((call) => String(call[0]))).toEqual([
			'/api/v1/groups/group%20a',
			'/api/v1/groups/group%20a/members',
		]);
	});

	it('patches identity and explicit null quota without converting milliseconds', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ id: 'group-a' }));
		vi.stubGlobal('fetch', fetchMock);

		await updateGroup('group a', {
			display_name: 'Platform Engineering',
			avatar_url: '',
			quota_allowance_credits: null,
		});
		const [url, init] = fetchMock.mock.calls[0];
		expect(String(url)).toBe('/api/v1/groups/group%20a');
		expect(init?.method).toBe('PATCH');
		expect(JSON.parse(String(init?.body))).toEqual({
			display_name: 'Platform Engineering',
			avatar_url: '',
			quota_allowance_credits: null,
		});
	});

	it('replaces the complete membership set and acknowledges deletion', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async (input) => {
			if (String(input).endsWith('/members')) {
				return jsonResponse({ users: [{ id: 'user-b' }, { id: 'user-c' }] });
			}
			return jsonResponse({ id: 'group-a', deleted: true });
		});
		vi.stubGlobal('fetch', fetchMock);

		await expect(replaceGroupMembers('group-a', { users: ['user-b', 'user-c'] })).resolves.toEqual([
			{ id: 'user-b' },
			{ id: 'user-c' },
		]);
		await expect(deleteGroup('group-a')).resolves.toEqual({ id: 'group-a', deleted: true });
		const replacement = fetchMock.mock.calls[0][1];
		expect(replacement?.method).toBe('PUT');
		expect(JSON.parse(String(replacement?.body))).toEqual({
			users: ['user-b', 'user-c'],
		});
		expect(fetchMock.mock.calls[1][1]?.method).toBe('DELETE');
	});

	it('keeps direct ID routes compatible with canonical-name resolution', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async (_input, init) => {
			if (init?.method === 'PUT') return jsonResponse({ users: [{ id: 'user-b' }] });
			if (init?.method === 'DELETE') return jsonResponse({ id: 'group-a', deleted: true });
			return jsonResponse({ id: 'group-a', name: 'target' });
		});
		vi.stubGlobal('fetch', fetchMock);

		await updateGroup('group-a', { display_name: 'Target' });
		await replaceGroupMembers('group-a', { users: ['user-b'] });
		await deleteGroup('group-a');

		expect(fetchMock.mock.calls.map((call) => String(call[0]))).toEqual([
			'/api/v1/groups/group-a',
			'/api/v1/groups/group-a/members',
			'/api/v1/groups/group-a',
		]);
		expect(fetchMock.mock.calls.map((call) => call[1]?.method)).toEqual([
			'PATCH',
			'PUT',
			'DELETE',
		]);
	});

	it('surfaces API validation errors to the settings forms', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse(
					{
						message: 'Invalid group update',
						validations: [{ field: 'quota_allowance_credits', detail: 'must be positive' }],
					},
					400
				)
			)
		);

		await expect(updateGroup('group-a', { quota_allowance_credits: -1 })).rejects.toMatchObject({
			status: 400,
			message: 'Invalid group update',
			validations: [{ field: 'quota_allowance_credits', detail: 'must be positive' }],
		});
	});
});
