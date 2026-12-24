import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Mock } from 'vitest';
import {
	createOAuth2Client,
	deleteOAuth2Client,
	listOAuth2Clients,
	listOAuth2ClientSecrets,
	listOAuth2Grants,
	retireOAuth2ClientSecret,
	revokeAllOAuth2Grants,
	revokeOAuth2Grant,
	rotateOAuth2ClientSecret,
	updateOAuth2Client,
	withQuery,
} from './oauth2-apps';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(body === null ? null : JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function stubFetch(body: unknown = {}, status = 200): Mock<Fetch> {
	const fetchMock = vi.fn<Fetch>(async () => jsonResponse(body, status));
	vi.stubGlobal('fetch', fetchMock);
	return fetchMock;
}

function stubCsrf(): void {
	vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
}

afterEach(() => {
	vi.unstubAllGlobals();
});

const client = {
	client_id: 'client_018f',
	organization_id: 'org-1',
	name: 'CI bridge',
	icon: '',
	client_type: 'confidential',
	redirect_uris: ['https://ci.example.com/cb'],
	grant_types: ['authorization_code', 'refresh_token'],
	scopes: ['read'],
	has_secret: true,
	created_by: 'user-1',
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-01T00:00:00Z',
};

const grant = {
	client_id: 'client_018f',
	organization_id: 'org-1',
	name: 'CI bridge',
	icon: '',
	client_type: 'confidential',
	scopes: ['read'],
	granted_at: '2026-01-02T00:00:00Z',
	last_used_at: null,
	access_expires_at: '2026-01-02T01:00:00Z',
	refresh_expires_at: null,
	active_grants: 1,
	pending_codes: 0,
};

const secretRow = {
	id: '018f0000-0000-7000-8000-000000000001',
	display_secret: 'lcs_ab12…',
	created_at: '2026-01-01T00:00:00Z',
	last_used_at: null,
	expires_at: null,
};

describe('oauth2 applications API', () => {
	it('lists clients through the organization-scoped query parameter', async () => {
		const fetchMock = stubFetch({ clients: [client] });
		await expect(listOAuth2Clients('org 1')).resolves.toEqual([client]);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/oauth2/clients?organization_id=org%201');
	});

	it('creates a client with the one-time secret riding on the response', async () => {
		stubCsrf();
		const input = {
			name: 'CI bridge',
			redirect_uris: ['https://ci.example.com/cb'],
			scopes: ['read'],
		};
		const fetchMock = stubFetch({ ...client, client_secret: 'lcs_secret' }, 201);
		await expect(createOAuth2Client('org-1', input)).resolves.toMatchObject({
			client_id: 'client_018f',
			client_secret: 'lcs_secret',
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/oauth2/clients?organization_id=org-1');
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'POST' });
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual(input);
	});

	it('patches and deletes one client by public id', async () => {
		stubCsrf();
		const input = {
			name: 'CI bridge',
			icon: '',
			redirect_uris: ['https://ci.example.com/cb'],
			grant_types: ['authorization_code'],
			scopes: ['read'],
		};
		let fetchMock = stubFetch(client);
		await expect(updateOAuth2Client('org-1', 'client/018f', input)).resolves.toMatchObject({
			client_id: 'client_018f',
		});
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/oauth2/clients/client%2F018f?organization_id=org-1'
		);
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'PATCH' });

		fetchMock = stubFetch(null, 204);
		await expect(deleteOAuth2Client('org-1', 'client_018f')).resolves.toBeUndefined();
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/oauth2/clients/client_018f?organization_id=org-1'
		);
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'DELETE' });
	});

	it('rotates additively: replacement plaintext plus its inventory id', async () => {
		stubCsrf();
		const fetchMock = stubFetch({ client_secret: 'lcs_rotated', client_secret_id: 'secret-2' });
		await expect(rotateOAuth2ClientSecret('org-1', 'client_018f')).resolves.toEqual({
			client_secret: 'lcs_rotated',
			client_secret_id: 'secret-2',
		});
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/oauth2/clients/client_018f/secret?organization_id=org-1'
		);
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'POST' });
	});

	it('lists the credential inventory (metadata envelope) newest first', async () => {
		const fetchMock = stubFetch({ secrets: [secretRow] });
		await expect(listOAuth2ClientSecrets('org-1', 'client_018f')).resolves.toEqual([secretRow]);
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/oauth2/clients/client_018f/secrets?organization_id=org-1'
		);
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'GET' });
	});

	it('retires ONE credential by inventory id', async () => {
		stubCsrf();
		const fetchMock = stubFetch(null, 204);
		await expect(retireOAuth2ClientSecret('org-1', 'client_018f', 'secret/2')).resolves.toBeUndefined();
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/oauth2/clients/client_018f/secrets/secret%2F2?organization_id=org-1'
		);
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'DELETE' });
	});

	it('lists grants for the caller and for an owner-queried subject', async () => {
		let fetchMock = stubFetch({ grants: [grant] });
		await expect(listOAuth2Grants()).resolves.toEqual([grant]);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/oauth2/grants');

		fetchMock = stubFetch({ grants: [] });
		await expect(listOAuth2Grants('user 2')).resolves.toEqual([]);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/oauth2/grants?user_id=user%202');
	});

	it('revokes per application and all applications as separate calls', async () => {
		stubCsrf();
		let fetchMock = stubFetch({ revoked: 1, codes: 2 });
		await expect(revokeOAuth2Grant('client/018f')).resolves.toEqual({ revoked: 1, codes: 2 });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/oauth2/grants/client%2F018f');
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'DELETE' });
		expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get('X-CSRF-Token')).toBe('proof');

		fetchMock = stubFetch({ revoked: 3, codes: 0 });
		await expect(revokeAllOAuth2Grants()).resolves.toEqual({ revoked: 3, codes: 0 });
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/oauth2/grants');
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'DELETE' });
	});
});

describe('query construction (withQuery)', () => {
	it('leaves paths without parameters untouched', () => {
		expect(withQuery('/oauth2/grants', [])).toBe('/oauth2/grants');
		expect(withQuery('/oauth2/grants', [['user_id', undefined]])).toBe('/oauth2/grants');
		expect(withQuery('/oauth2/grants', [['user_id', '']])).toBe('/oauth2/grants');
	});

	it('opens the query with ? for the first parameter and & for subsequent ones', () => {
		expect(withQuery('/oauth2/clients', [['organization_id', 'org 1']])).toBe(
			'/oauth2/clients?organization_id=org%201'
		);
		expect(
			withQuery('/oauth2/grants', [
				['user_id', 'user-2'],
				['include_expired', 'false'],
			])
		).toBe('/oauth2/grants?user_id=user-2&include_expired=false');
	});

	it('extends a path that already carries a query string without a second ?', () => {
		const url = withQuery('/oauth2/grants?user_id=me', [['include_expired', 'true']]);
		expect(url).toBe('/oauth2/grants?user_id=me&include_expired=true');
		expect(url.match(/\?/g)).toHaveLength(1);
	});
});

/**
 * Regression pin for the original bug: suffixed client routes joined the
 * organization parameter with `&` and no preceding `?`
 * (`/oauth2/clients/{id}&organization_id=…`), so the server read the whole
 * tail as part of the path. Every URL below must open its query with `?`
 * exactly once, keep the endpoint path intact, and never lead a parameter
 * with a bare `&`.
 */
describe('oauth2 applications API URL shapes', () => {
	function requestedUrl(fetchMock: Mock<Fetch>): string {
		return String(fetchMock.mock.calls[0][0]);
	}

	function expectOneQuery(url: string, query: string): void {
		expect(url.match(/\?/g), url).toHaveLength(1);
		expect(url, url).not.toMatch(/[^?]&/);
		expect(url.endsWith(`?${query}`), url).toBe(true);
	}

	it('parameterizes every client CRUD route with a single ? query', async () => {
		stubCsrf();
		let fetchMock = stubFetch({ clients: [] });
		await listOAuth2Clients('org-1');
		expect(requestedUrl(fetchMock)).toBe('/api/v1/oauth2/clients?organization_id=org-1');

		fetchMock = stubFetch(client, 201);
		await createOAuth2Client('org-1', { name: 'x', redirect_uris: ['https://a.example/cb'] });
		expect(requestedUrl(fetchMock)).toBe('/api/v1/oauth2/clients?organization_id=org-1');

		fetchMock = stubFetch(client);
		await updateOAuth2Client('org-1', 'client_018f', {
			name: 'x',
			icon: '',
			redirect_uris: ['https://a.example/cb'],
			grant_types: ['authorization_code'],
			scopes: [],
		});
		expectOneQuery(requestedUrl(fetchMock), 'organization_id=org-1');
		expect(requestedUrl(fetchMock)).toMatch(/^\/api\/v1\/oauth2\/clients\/client_018f\?/);

		fetchMock = stubFetch(null, 204);
		await deleteOAuth2Client('org-1', 'client_018f');
		expectOneQuery(requestedUrl(fetchMock), 'organization_id=org-1');

		fetchMock = stubFetch({ client_secret: 'lcs_x', client_secret_id: 'secret-1' });
		await rotateOAuth2ClientSecret('org-1', 'client_018f');
		expect(requestedUrl(fetchMock)).toBe(
			'/api/v1/oauth2/clients/client_018f/secret?organization_id=org-1'
		);

		fetchMock = stubFetch({ secrets: [] });
		await listOAuth2ClientSecrets('org-1', 'client_018f');
		expectOneQuery(requestedUrl(fetchMock), 'organization_id=org-1');
		expect(requestedUrl(fetchMock)).toMatch(
			/^\/api\/v1\/oauth2\/clients\/client_018f\/secrets\?/
		);

		fetchMock = stubFetch(null, 204);
		await retireOAuth2ClientSecret('org-1', 'client_018f', 'secret-1');
		expectOneQuery(requestedUrl(fetchMock), 'organization_id=org-1');
		expect(requestedUrl(fetchMock)).toMatch(
			/^\/api\/v1\/oauth2\/clients\/client_018f\/secrets\/secret-1\?/
		);
	});

	it('keeps unparameterized grant routes query-free', async () => {
		let fetchMock = stubFetch({ grants: [] });
		await listOAuth2Grants();
		expect(requestedUrl(fetchMock)).toBe('/api/v1/oauth2/grants');
		expect(requestedUrl(fetchMock)).not.toContain('?');
		expect(requestedUrl(fetchMock)).not.toContain('&');

		stubCsrf();
		fetchMock = stubFetch({ revoked: 0, codes: 0 });
		await revokeOAuth2Grant('client_018f');
		expect(requestedUrl(fetchMock)).toBe('/api/v1/oauth2/grants/client_018f');

		fetchMock = stubFetch({ revoked: 0, codes: 0 });
		await revokeAllOAuth2Grants();
		expect(requestedUrl(fetchMock)).toBe('/api/v1/oauth2/grants');
	});

	it('parameterizes the grant listing once when a subject is named', async () => {
		const fetchMock = stubFetch({ grants: [] });
		await listOAuth2Grants('second user');
		expectOneQuery(requestedUrl(fetchMock), 'user_id=second%20user');
	});
});
