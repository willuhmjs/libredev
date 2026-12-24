import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	authorizeRedirectUrl,
	getExternalAuthStatus,
	listExternalAuth,
	parseCallbackParams,
	templateExternalAuth,
	unlinkExternalAuth,
} from './external-auth';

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

describe('external Git auth API', () => {
	it('lists configured providers and metadata-only links', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				providers: [
					{
						id: 'github',
						type: 'github',
						display_name: 'GitHub',
						display_icon: '',
						allow_refresh: true,
						allow_validate: true,
						supports_revocation: true,
						code_challenge_methods_supported: ['S256'],
					},
				],
				links: [
					{
						provider_id: 'github',
						created_at: '2026-01-01T00:00:00Z',
						updated_at: '2026-01-02T00:00:00Z',
						has_refresh_token: true,
						expires_at: '2026-02-01T00:00:00Z',
						authenticated: true,
						validate_error: '',
						provider_username: 'octocat',
					},
				],
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		const listed = await listExternalAuth();
		expect(listed.providers[0].id).toBe('github');
		expect(listed.links[0]).not.toHaveProperty('access_token');
		expect(listed.links[0]).not.toHaveProperty('refresh_token');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/external-auth');
	});

	it('reads one provider status with an encoded path', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				authenticated: false,
				display_name: 'Gitea',
				user: null,
				expires_at: null,
				has_refresh_token: false,
				validate_error: '',
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		const status = await getExternalAuthStatus('team git');
		expect(status.authenticated).toBe(false);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/external-auth/team%20git');
	});

	it('unlinks with DELETE and the double-submit CSRF proof', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ token_revoked: true }));
		vi.stubGlobal('fetch', fetchMock);

		const result = await unlinkExternalAuth('gitlab');
		expect(result.token_revoked).toBe(true);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/external-auth/gitlab');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('DELETE');
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('proof');
	});

	it('reads requirement status for an exact template version', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([
				{
					id: 'github',
					type: 'github',
					display_name: 'GitHub',
					display_icon: '',
					authenticate_url: '/api/v1/external-auth/github/authorize',
					authenticated: false,
					optional: false,
					configured: true,
					expires_at: null,
					validate_error: 'Connect this Git provider in settings before continuing.',
				},
			])
		);
		vi.stubGlobal('fetch', fetchMock);

		const requirements = await templateExternalAuth('version id');
		expect(requirements[0].authenticated).toBe(false);
		expect(requirements[0].optional).toBe(false);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/templateversions/version%20id/external-auth');
	});

	it('builds the authorize navigation URL without any credential-shaped parameter', () => {
		const url = authorizeRedirectUrl('team git', '/templates/dev/new-workspace?name=a b');
		expect(url).toBe(
			'/api/v1/external-auth/team%20git/authorize?redirect=%2Ftemplates%2Fdev%2Fnew-workspace%3Fname%3Da%20b'
		);
		for (const forbidden of ['code=', 'state=', 'access_token', 'refresh_token']) {
			expect(url).not.toContain(forbidden);
		}
		const defaults = authorizeRedirectUrl('github');
		expect(defaults).toBe(
			'/api/v1/external-auth/github/authorize?redirect=%2F%40me%2Fsettings%2Fexternal-auth'
		);
		expect(authorizeRedirectUrl('github', '')).toBe('/api/v1/external-auth/github/authorize');
	});

	it('parses only the three server-emitted callback outcomes', () => {
		expect(
			parseCallbackParams(new URLSearchParams('provider=github&external_auth=linked'))
		).toEqual({
			outcome: 'linked',
			providerId: 'github',
		});
		expect(
			parseCallbackParams(new URLSearchParams('provider=git&external_auth=denied'))?.outcome
		).toBe('denied');
		expect(
			parseCallbackParams(new URLSearchParams('provider=git&external_auth=error'))?.outcome
		).toBe('error');
		expect(parseCallbackParams(new URLSearchParams('external_auth=forged'))).toBeNull();
		expect(parseCallbackParams(new URLSearchParams('provider=git'))).toBeNull();
		expect(parseCallbackParams(new URLSearchParams(''))).toBeNull();
		// Credential-shaped parameters are never echoed back as banner state.
		expect(
			parseCallbackParams(new URLSearchParams('external_auth=linked&code=secret&state=secret'))
		).toEqual({ outcome: 'linked', providerId: '' });
	});
});
