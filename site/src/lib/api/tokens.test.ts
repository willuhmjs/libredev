import { afterEach, describe, expect, it, vi } from 'vitest';
import { createToken, deleteToken, getToken } from './tokens';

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
