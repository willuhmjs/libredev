import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	createToken,
	createUserToken,
	deleteToken,
	getToken,
	getTokenConfig,
	groupScopeCatalog,
	listScopeCatalog,
	listUserTokens,
	parseAllowedResources,
	type ScopeCatalogEntry,
	revokeAllUserTokens,
	revokeUserToken,
} from './tokens';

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

describe('token minting', () => {
	it('posts the name and lifetime and returns the shown-once secret', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ token: 'ldv_pat_abcdefghijkl_x' }, 201)
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(createToken({ name: 'ci', lifetime_ms: 86_400_000 })).resolves.toEqual({
			token: 'ldv_pat_abcdefghijkl_x',
		});

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/me/tokens');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual({ name: 'ci', lifetime_ms: 86_400_000 });
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('proof');
	});
});

describe('token revocation', () => {
	it('deletes by token id and treats 204 as success', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(deleteToken('token id/1')).resolves.toBeUndefined();

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/tokens/token%20id%2F1');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('DELETE');
	});
});

describe('token lookup', () => {
	it('reads one token view for the list-row refresh path', async () => {
		const token = {
			id: 'token-id',
			user_id: 'user-id',
			name: 'ci',
			kind: 'pat',
			scopes: ['read'],
			created_at: '2026-01-01T00:00:00Z',
			expires_at: '2026-01-08T00:00:00Z',
			last_used_at: null,
			revoked_at: null,
		};
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(token));
		vi.stubGlobal('fetch', fetchMock);

		await expect(getToken('token-id')).resolves.toEqual(token);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/tokens/token-id');
	});
});

describe('token listing filters', () => {
	it('encodes fleet filters on the user tokens route', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse([]));
		vi.stubGlobal('fetch', fetchMock);

		await listUserTokens('ada', {
			include_all: true,
			include_expired: false,
			kind: 'pat',
		});

		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/users/ada/tokens?include_all=true&include_expired=false&kind=pat'
		);
	});

	it('defaults to the caller without a query string', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse([]));
		vi.stubGlobal('fetch', fetchMock);

		await listUserTokens();

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/me/tokens');
	});
});

describe('fleet token administration', () => {
	it('creates and revokes through the fleet routes', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi
			.fn<Fetch>()
			.mockImplementation(async () => jsonResponse({ token: 'ldv_pat_x' }, 201));
		vi.stubGlobal('fetch', fetchMock);

		await createUserToken('ada', {
			name: 'ops',
			allowed_resources: ['11111111-1111-4111-8111-111111111111'],
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/ada/tokens');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			name: 'ops',
			allowed_resources: ['11111111-1111-4111-8111-111111111111'],
		});

		fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
		await revokeUserToken('ada', 'tok/1');
		expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/users/ada/tokens/tok%2F1');
		expect(fetchMock.mock.calls[1][1]?.method).toBe('DELETE');

		await revokeAllUserTokens('ada');
		expect(fetchMock.mock.calls[2][0]).toBe('/api/v1/users/ada/tokens');
		expect(fetchMock.mock.calls[2][1]?.method).toBe('DELETE');
	});
});

describe('token config', () => {
	it('reads the lifetime policy', async () => {
		const policy = { default_token_lifetime_ms: 604_800_000, max_token_lifetime_ms: 1_000 };
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(policy));
		vi.stubGlobal('fetch', fetchMock);

		await expect(getTokenConfig()).resolves.toEqual(policy);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/tokens/config');
	});
});

describe('allow-list parsing', () => {
	it('splits, dedupes, and reports invalid entries', () => {
		const id = '22222222-2222-4222-8222-222222222222';
		const parsed = parseAllowedResources(`${id}, ${id}\n nonsense ${id.toUpperCase()}`);
		expect(parsed.ids).toEqual([id]);
		expect(parsed.invalid).toEqual(['nonsense']);
	});

	it('accepts an empty textarea', () => {
		expect(parseAllowedResources('  \n ')).toEqual({ ids: [], invalid: [] });
	});
});

describe('scope catalog discovery', () => {
	it('reads the public catalog and unwraps the scopes array', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				scopes: [
					{ name: 'read', description: 'Read-side verb.' },
					{ name: 'workspace:create', description: 'Create workspaces.' },
				],
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(listScopeCatalog()).resolves.toEqual([
			{ name: 'read', description: 'Read-side verb.' },
			{ name: 'workspace:create', description: 'Create workspaces.' },
		]);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/auth/scopes');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('GET');
	});

	it('groups full access first, then general verbs, then sorted prefix families', () => {
		const entry = (name: string): ScopeCatalogEntry => ({ name, description: `${name}.` });
		const groups = groupScopeCatalog([
			entry('read'),
			entry('workspace:create'),
			entry('libredev:all'),
			entry('deployment:read'),
			entry('update'),
			entry('workspace:stop'),
			entry('audit_log:read'),
		]);
		expect(groups.map((group) => group.label)).toEqual([
			'Full access',
			'General verbs',
			'audit_log',
			'deployment',
			'workspace',
		]);
		// Server catalog order is retained inside each group.
		expect(groups[2].entries.map((e) => e.name)).toEqual(['audit_log:read']);
		expect(groups[4].entries.map((e) => e.name)).toEqual(['workspace:create', 'workspace:stop']);
	});

	it('omits empty groups instead of rendering stray headers', () => {
		const groups = groupScopeCatalog([
			{ name: 'read', description: 'Read-side verb.' },
			{ name: 'update', description: 'Mutation verb.' },
		]);
		expect(groups.map((group) => group.label)).toEqual(['General verbs']);
	});
});
