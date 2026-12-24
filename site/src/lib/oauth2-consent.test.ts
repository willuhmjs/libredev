import { describe, expect, it } from 'vitest';
import {
	loadOAuth2Consent,
	oauth2AuthorizePath,
	oauth2ConsentPath,
	oauth2CsrfToken,
	oauth2LoginHref,
	submitOAuth2Decision,
	type OAuth2ConsentPayload,
} from './oauth2-consent';

const search =
	'?client_id=client_test&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback&response_type=code&scope=read+write&state=a%20b&custom=one&custom=two&resource=https%3A%2F%2Fapi.example.com';

const payload: OAuth2ConsentPayload = {
	consent: {
		client_id: 'client_test',
		client_name: 'Example app',
		client_type: 'public',
		requested_scopes: ['read', 'write'],
		redirect_uri: 'https://app.example.com/callback',
		state: 'a b',
	},
	subject: { username: 'alice', email: 'alice@example.com' },
};

describe('OAuth2 consent browser contract', () => {
	it('preserves the complete raw query on both consent endpoints', () => {
		expect(oauth2ConsentPath(search)).toBe(`/oauth2/consent${search}`);
		expect(oauth2AuthorizePath(search)).toBe(`/oauth2/authorize${search}`);
	});

	it('builds a local login return containing the same query', () => {
		const returnTo = `/consent${search}`;
		expect(oauth2LoginHref(search)).toBe(`/login?redirect_uri=${encodeURIComponent(returnTo)}`);
	});

	it('loads consent details with the session cookie and exact query', async () => {
		let requested = '';
		let credentials: RequestCredentials | undefined;
		const result = await loadOAuth2Consent(search, {
			fetch: async (input, init) => {
				requested = String(input);
				credentials = init?.credentials;
				return new Response(JSON.stringify(payload), {
					status: 200,
					headers: { 'Content-Type': 'application/json' },
				});
			},
		});
		expect(result).toEqual(payload);
		expect(requested).toBe(`/oauth2/consent${search}`);
		expect(credentials).toBe('include');
	});

	it('submits approve and deny with the original query and CSRF proof', async () => {
		for (const [decision, approve] of [
			['approve', 'true'],
			['deny', 'false'],
		] as const) {
			let requested = '';
			let body = '';
			let headers: Headers | undefined;
			const destination = await submitOAuth2Decision(search, decision, {
				csrfToken: 'csrf-proof',
				fetch: async (input, init) => {
					requested = String(input);
					body = String(init?.body);
					headers = new Headers(init?.headers);
					return new Response(
						JSON.stringify({ redirect: 'https://app.example.com/callback?code=abc' }),
						{ status: 200, headers: { 'Content-Type': 'application/json' } }
					);
				},
			});
			expect(destination).toBe('https://app.example.com/callback?code=abc');
			expect(requested).toBe(`/oauth2/authorize${search}`);
			expect(body).toBe(`approve=${approve}`);
			expect(headers?.get('X-CSRF-Token')).toBe('csrf-proof');
			expect(headers?.get('Accept')).toBe('application/json');
		}
	});

	it('fails closed before fetch when the CSRF proof is unavailable', async () => {
		let called = false;
		await expect(
			submitOAuth2Decision(search, 'approve', {
				csrfToken: '',
				fetch: async () => {
					called = true;
					return new Response('{}');
				},
			})
		).rejects.toMatchObject({ code: 'CSRF_TOKEN_MISSING' });
		expect(called).toBe(false);
	});

	it('reads and decodes the readable CSRF cookie', () => {
		expect(oauth2CsrfToken('other=value; libredev_csrf=csrf%20proof')).toBe('csrf proof');
		expect(oauth2CsrfToken('other=value')).toBeNull();
	});
});
