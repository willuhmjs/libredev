import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	getUserQuota,
	getUserWorkspaceQuota,
	listOrganizationGroups,
	listQuotaPolicies,
	putQuotaPolicy,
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
		expect(groups[0]).toMatchObject({ name: 'team', quota_allowance_ms: 86_400_000 });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org%20id/groups');
	});
});

describe('quota policy routes (uptime-ms contract)', () => {
	it('lists the organization policies as a plain array', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([
				{
					owner_id: 'user-id',
					organization_id: 'org-id',
					allowance_ms: 3_600_000,
					consumed_ms: 120_000,
					fence_version: 2,
					updated_at: '2026-01-01T00:00:00Z',
				},
			])
		);
		vi.stubGlobal('fetch', fetchMock);

		const policies = await listQuotaPolicies('org-id');
		expect(policies[0]).toMatchObject({ owner_id: 'user-id', allowance_ms: 3_600_000 });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org-id/quotas');
	});

	it('upserts one owner allowance in milliseconds (PUT body names owner_id)', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				owner_id: 'user-id',
				organization_id: 'org-id',
				allowance_ms: 7_200_000,
				consumed_ms: 0,
				fence_version: 3,
				updated_at: '2026-01-02T00:00:00Z',
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		const policy = await putQuotaPolicy('org-id', { owner_id: 'user-id', allowance_ms: 7_200_000 });
		expect(policy.allowance_ms).toBe(7_200_000);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/organizations/org-id/quotas');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('PUT');
		expect(JSON.parse(String(init?.body))).toEqual({
			owner_id: 'user-id',
			allowance_ms: 7_200_000,
		});
	});

	it('reads the per-user quota with the required organization query', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ allowance_ms: 1, consumed_ms: 0 }));
		vi.stubGlobal('fetch', fetchMock);

		await getUserQuota('alice', 'org-id');
		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.pathname).toBe('/api/v1/users/alice/quota');
		expect(url.searchParams.get('organization_id')).toBe('org-id');
	});

	it('reads the workspace uptime ledger rows', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([{ workspace_id: 'ws-id', allowance_ms: 10, consumed_ms: 4 }])
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(getUserWorkspaceQuota('user id', 'org id')).resolves.toEqual([
			{ workspace_id: 'ws-id', allowance_ms: 10, consumed_ms: 4 },
		]);
		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.pathname).toBe('/api/v1/users/user%20id/workspace-quota');
		expect(url.searchParams.get('organization_id')).toBe('org id');
	});
});
