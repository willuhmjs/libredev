import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	formatOidcClaims,
	getMyOidcClaims,
	getUserOidcClaims,
	isSensitiveOidcClaimKey,
	type OidcClaimsResponse,
} from './oidc-claims';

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

describe('GET /users/me/oidc-claims contract', () => {
	it('reads the fixed owner route without a user identifier or request body', async () => {
		const claims: OidcClaimsResponse = {
			sub: 'subject-1',
			groups: ['engineering', 'ops'],
			profile: { name: 'Ada' },
		};
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(claims));
		vi.stubGlobal('fetch', fetchMock);

		await expect(getMyOidcClaims()).resolves.toEqual(claims);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/me/oidc-claims');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('GET');
		expect(init?.body).toBeUndefined();
		expect(init?.credentials).toBe('include');
	});

	it('preserves the top-level empty object and the API error envelope', async () => {
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(jsonResponse({}))
			.mockResolvedValueOnce(
				jsonResponse({ message: 'No linked OIDC identity.', code: 'VALIDATION' }, 400)
			);
		vi.stubGlobal('fetch', fetchMock);

		await expect(getMyOidcClaims()).resolves.toEqual({});
		await expect(getMyOidcClaims()).rejects.toMatchObject({ status: 400 });
	});
});

describe('GET /debug/users/{user}/oidc-claims contract', () => {
	it('addresses the encoded target and preserves the top-level response', async () => {
		const claims: OidcClaimsResponse = {
			sub: 'subject-2',
			nested: { groups: ['engineering'], access_token: '[redacted]' },
		};
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(claims));
		vi.stubGlobal('fetch', fetchMock);

		await expect(getUserOidcClaims('alice/ops')).resolves.toEqual(claims);
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/debug/users/alice%2Fops/oidc-claims'
		);
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('GET');
		expect(init?.body).toBeUndefined();
		expect(init?.credentials).toBe('include');
	});

	it('surfaces the non-OIDC and forbidden status envelopes', async () => {
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(
				jsonResponse({ message: 'No linked OIDC identity.', code: 'VALIDATION_FAILED' }, 400)
			)
			.mockResolvedValueOnce(jsonResponse({ message: 'Forbidden', code: 'FORBIDDEN' }, 403));
		vi.stubGlobal('fetch', fetchMock);

		await expect(getUserOidcClaims('password-user')).rejects.toMatchObject({ status: 400 });
		await expect(getUserOidcClaims('password-user')).rejects.toMatchObject({ status: 403 });
	});
});

describe('OIDC claims display formatting', () => {
	it('pretty-prints the flattened object without adding an envelope', () => {
		const formatted = formatOidcClaims({
			sub: 'subject-1',
			groups: ['engineering', 'ops'],
			profile: { name: 'Ada', login_count: 3 },
		});

		expect(formatted).toContain('\n  "sub": "subject-1",');
		expect(formatted).toContain('"groups": [');
		expect(formatted).toContain('"profile": {');
		expect(formatted).not.toContain('"claims":');
	});

	it('omits sensitive keys recursively, including credential columns and camel-case variants', () => {
		const formatted = formatOidcClaims({
			sub: 'subject-1',
			access_token: 'access-canary',
			refreshToken: 'refresh-canary',
			client_secret: 'client-canary',
			oauth_access_token: 'column-access-canary',
			oauthRefreshToken: 'column-refresh-canary',
			credentials: { password: 'password-canary' },
			nested: {
				id_token: 'id-canary',
				apiKey: 'api-canary',
				safe: 'visible',
			},
			list: [{ clientSecret: 'nested-client-canary', role: 'admin' }],
		});

		for (const canary of [
			'access-canary',
			'refresh-canary',
			'client-canary',
			'column-access-canary',
			'column-refresh-canary',
			'password-canary',
			'id-canary',
			'api-canary',
			'nested-client-canary',
			'access_token',
			'refreshToken',
			'client_secret',
			'oauth_access_token',
			'oauthRefreshToken',
			'credentials',
			'id_token',
			'apiKey',
			'clientSecret',
		]) {
			expect(formatted).not.toContain(canary);
		}
		expect(formatted).toContain('"sub": "subject-1"');
		expect(formatted).toContain('"safe": "visible"');
		expect(formatted).toContain('"role": "admin"');
	});

	it('uses the same normalized sensitive-key decisions as the server contract', () => {
		for (const key of [
			'access-token',
			'refresh.token',
			'oidc_client_secret',
			'user_credentials',
			'proxy-authorization',
		]) {
			expect(isSensitiveOidcClaimKey(key)).toBe(true);
		}
		expect(isSensitiveOidcClaimKey('groups')).toBe(false);
		expect(isSensitiveOidcClaimKey('email_verified')).toBe(false);
	});
});
