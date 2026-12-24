import { afterEach, describe, expect, it, vi } from 'vitest';

// The svelte-query barrel ships .svelte components that the node test
// environment cannot load; the factories only need `queryOptions` to pass
// their options through unchanged (mirrors queries/auth.test.ts).
vi.mock('@tanstack/svelte-query', () => ({ queryOptions: (options: unknown) => options }));

const {
	memberRolesQueryOptions,
	organizationDetailQueryOptions,
	organizationKeys,
	organizationMemberQueryOptions,
	organizationMembersQueryOptions,
} = await import('./organizations');
const { groupsQueryOptions, quotasQueryOptions } = await import('./directories');

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

interface QueryOptionsLike {
	queryKey: readonly unknown[];
	queryFn: (context: unknown) => Promise<unknown>;
	enabled?: boolean;
}

function jsonResponse(body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status: 200,
		headers: { 'Content-Type': 'application/json' },
	});
}

/**
 * Minimal stand-in for the query cache: entries addressed by the factory's
 * own `queryKey`, fetching through the factory's `queryFn` only on a miss.
 * Isolation claims made against this must hold structurally for the real
 * cache too, because TanStack addresses entries by the same key.
 */
class FakeCache {
	#entries = new Map<string, unknown>();

	async fetch(options: QueryOptionsLike): Promise<unknown> {
		const key = JSON.stringify(options.queryKey);
		if (this.#entries.has(key)) return this.#entries.get(key);
		const value = await options.queryFn({} as never);
		this.#entries.set(key, value);
		return value;
	}

	peek(options: QueryOptionsLike): unknown {
		return this.#entries.get(JSON.stringify(options.queryKey));
	}
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('organization query keys are organization-scoped', () => {
	it('keys differ per organization so cached rows cannot cross over', () => {
		expect(organizationKeys.members('org-A')).not.toEqual(organizationKeys.members('org-B'));
		expect(organizationKeys.memberDetail('org-A', 'user-A')).not.toEqual(
			organizationKeys.memberDetail('org-B', 'user-A')
		);
		expect(organizationKeys.memberDetail('org-A', 'user-A')).not.toEqual(
			organizationKeys.memberDetail('org-A', 'user-B')
		);
		expect(organizationKeys.detail('org-A')).not.toEqual(organizationKeys.detail('org-B'));
		expect(organizationKeys.memberRoles('org-A')).not.toEqual(
			organizationKeys.memberRoles('org-B')
		);
		expect(groupsQueryOptions('org-A').queryKey).not.toEqual(groupsQueryOptions('org-B').queryKey);
		expect(quotasQueryOptions('org-A').queryKey).not.toEqual(quotasQueryOptions('org-B').queryKey);
	});

	it('organization-scoped queries stay disabled without an organization', () => {
		expect(organizationDetailQueryOptions(undefined).enabled).toBe(false);
		expect(organizationMembersQueryOptions(undefined).enabled).toBe(false);
		expect(organizationMemberQueryOptions(undefined, undefined).enabled).toBe(false);
		expect(organizationMemberQueryOptions('org-A', undefined).enabled).toBe(false);
		expect(memberRolesQueryOptions(undefined).enabled).toBe(false);
		expect(groupsQueryOptions(undefined).enabled).toBe(false);
		expect(quotasQueryOptions(undefined).enabled).toBe(false);
	});
});

describe('cache isolation when the active organization switches', () => {
	it('serves only the rows fetched for the requested organization', async () => {
		const member = (username: string) => ({
			joined_at: '2026-01-01T00:00:00Z',
			roles: [],
			user: { id: `user-${username}`, username },
		});
		const fetchMock = vi.fn<Fetch>(async (input) => {
			const path = String(input);
			if (path.includes('org-A')) return jsonResponse({ members: [member('alice')] });
			if (path.includes('org-B')) return jsonResponse({ members: [member('bob')] });
			return jsonResponse({ members: [] });
		});
		vi.stubGlobal('fetch', fetchMock);
		const cache = new FakeCache();

		const membersA = (await cache.fetch(
			organizationMembersQueryOptions('org-A') as unknown as QueryOptionsLike
		)) as unknown;
		expect(membersA).toMatchObject([{ user: { username: 'alice' } }]);

		// Switching organizations must hit the network again for org B and
		// never replay org A's cached rows.
		const membersB = (await cache.fetch(
			organizationMembersQueryOptions('org-B') as unknown as QueryOptionsLike
		)) as unknown;
		expect(membersB).toMatchObject([{ user: { username: 'bob' } }]);
		expect(fetchMock.mock.calls.map((call) => String(call[0]))).toEqual([
			'/api/v1/organizations/org-A/members',
			'/api/v1/organizations/org-B/members',
		]);

		// Each cache entry still holds exactly its own organization's data.
		expect(
			cache.peek(organizationMembersQueryOptions('org-A') as unknown as QueryOptionsLike)
		).toMatchObject([{ user: { username: 'alice' } }]);
		expect(
			cache.peek(organizationMembersQueryOptions('org-B') as unknown as QueryOptionsLike)
		).toMatchObject([{ user: { username: 'bob' } }]);

		// Switching back reads org A's entry, not org B's, without refetching.
		const again = (await cache.fetch(
			organizationMembersQueryOptions('org-A') as unknown as QueryOptionsLike
		)) as unknown;
		expect(again).toMatchObject([{ user: { username: 'alice' } }]);
		expect(fetchMock).toHaveBeenCalledTimes(2);
	});

	it('fetches one member by organization and user without a collection fallback', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				joined_at: '2026-01-01T00:00:00Z',
				roles: ['reader'],
				user: { id: 'user-ada', username: 'ada' },
			})
		);
		vi.stubGlobal('fetch', fetchMock);
		const cache = new FakeCache();
		const result = (await cache.fetch(
			organizationMemberQueryOptions('org-A', 'ada') as unknown as QueryOptionsLike
		)) as unknown;
		expect(result).toMatchObject({ roles: ['reader'], user: { username: 'ada' } });
		expect(fetchMock.mock.calls.map((call) => String(call[0]))).toEqual([
			'/api/v1/organizations/org-A/members/ada',
		]);
	});

	it('detail and role queries address their own organization paths', async () => {
		const fetchMock = vi.fn<Fetch>(async (input) => {
			const path = String(input);
			if (path.endsWith('/members/roles')) {
				return jsonResponse({
					roles: [{ id: `role-for-${path.includes('org-A') ? 'a' : 'b'}` }],
				});
			}
			return jsonResponse({
				id: path.includes('org-A') ? 'org-A' : 'org-B',
				name: path.includes('org-A') ? 'alpha' : 'beta',
			});
		});
		vi.stubGlobal('fetch', fetchMock);
		const cache = new FakeCache();

		await expect(
			cache.fetch(organizationDetailQueryOptions('org-A') as unknown as QueryOptionsLike)
		).resolves.toMatchObject({ id: 'org-A' });
		await expect(
			cache.fetch(organizationDetailQueryOptions('org-B') as unknown as QueryOptionsLike)
		).resolves.toMatchObject({ id: 'org-B' });
		const rolesA = await cache.fetch(
			memberRolesQueryOptions('org-A') as unknown as QueryOptionsLike
		);
		const rolesB = await cache.fetch(
			memberRolesQueryOptions('org-B') as unknown as QueryOptionsLike
		);
		expect(rolesA).toMatchObject([{ id: 'role-for-a' }]);
		expect(rolesB).toMatchObject([{ id: 'role-for-b' }]);
	});
});
