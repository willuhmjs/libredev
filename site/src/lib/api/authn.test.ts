import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	beginGithubConversion,
	beginOidcConversion,
	changePassword,
	redeemOneTimePasscode,
	requestOneTimePasscode,
} from './authn';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function emptyResponse(status = 204): Response {
	return new Response(null, { status });
}

function setCsrfCookie(value: string | undefined): void {
	vi.stubGlobal('document', {
		cookie: value === undefined ? '' : `libredev_csrf=${encodeURIComponent(value)}`,
	});
}

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('password change', () => {
	it('puts the old and new password with the CSRF proof', async () => {
		setCsrfCookie('proof');
		const fetchMock = vi.fn<Fetch>(async () => emptyResponse());
		vi.stubGlobal('fetch', fetchMock);

		await changePassword('old-pass', 'new-pass');

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/me/password');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('PUT');
		expect(JSON.parse(String(init?.body))).toEqual({
			old_password: 'old-pass',
			new_password: 'new-pass',
		});
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('proof');
	});
});

describe('one-time passcode recovery', () => {
	it('requests a passcode without a CSRF proof for anonymous visitors', async () => {
		setCsrfCookie(undefined);
		const fetchMock = vi.fn<Fetch>(async () => emptyResponse());
		vi.stubGlobal('fetch', fetchMock);

		await requestOneTimePasscode('dev@example.com');

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/auth/otp/request');
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual({ email: 'dev@example.com' });
		expect(new Headers(init?.headers).has('X-CSRF-Token')).toBe(false);
	});

	it('redeems the passcode with the replacement password', async () => {
		setCsrfCookie(undefined);
		const fetchMock = vi.fn<Fetch>(async () => emptyResponse());
		vi.stubGlobal('fetch', fetchMock);

		await redeemOneTimePasscode({ email: 'dev@example.com', otp: '123456', password: 'new-pass' });

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/auth/otp/change-password');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			email: 'dev@example.com',
			otp: '123456',
			password: 'new-pass',
		});
	});

	it('surfaces the spec-17 envelope from a rejected passcode', async () => {
		setCsrfCookie(undefined);
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse(
				{
					message: 'Incorrect email or one-time passcode.',
					code: 'UNAUTHORIZED',
					request_id: 'req-1',
				},
				401
			)
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(
			redeemOneTimePasscode({ email: 'dev@example.com', otp: '000000', password: 'x' })
		).rejects.toMatchObject({
			status: 401,
			message: 'Incorrect email or one-time passcode.',
			code: 'UNAUTHORIZED',
			requestId: 'req-1',
		});
	});
});

describe('OIDC account conversion API', () => {
	it('posts the current password and returns the browser handoff', async () => {
		setCsrfCookie(undefined);
		let request: { input: RequestInfo | URL; init?: RequestInit } | undefined;
		const fetchMock = vi.fn<Fetch>(async (input, init) => {
			request = { input, init };
			return new Response(
				JSON.stringify({
					state: 'oidc-convert:state',
					expires_at: '2026-12-23T12:05:00Z',
					login_url: '/api/v1/auth/oidc/login?convert=oidc-convert%3Astate',
					user_id: '11111111-1111-1111-1111-111111111111',
					admin_initiated: false,
				}),
				{ status: 201, headers: { 'content-type': 'application/json' } }
			);
		});
		vi.stubGlobal('fetch', fetchMock);

		const result = await beginOidcConversion('current-password', '/@me/settings/security');

		expect(request?.input).toBe('/api/v1/users/me/oidc/convert');
		expect(request?.init?.method).toBe('POST');
		expect(JSON.parse(String(request?.init?.body))).toEqual({
			password: 'current-password',
			redirect: '/@me/settings/security',
		});
		expect(result.state).toBe('oidc-convert:state');
		expect(result.login_url).toContain('/api/v1/auth/oidc/login');
	});
});

describe('GitHub account conversion API', () => {
	it('posts password proof and returns the browser handoff', async () => {
		setCsrfCookie(undefined);
		let request: { input: RequestInfo | URL; init?: RequestInit } | undefined;
		const fetchMock = vi.fn<Fetch>(async (input, init) => {
			request = { input, init };
			return new Response(
				JSON.stringify({
					state: 'github-convert:state',
					expires_at: '2026-12-23T12:05:00Z',
					login_url: '/api/v1/auth/github/login?convert=github-convert%3Astate',
					user_id: '11111111-1111-1111-1111-111111111111',
					admin_initiated: false,
				}),
				{ status: 201, headers: { 'content-type': 'application/json' } }
			);
		});
		vi.stubGlobal('fetch', fetchMock);

		const result = await beginGithubConversion('current-password', '/@me/settings/security');

		expect(request?.input).toBe('/api/v1/users/me/github/convert');
		expect(request?.init?.method).toBe('POST');
		expect(JSON.parse(String(request?.init?.body))).toEqual({
			password: 'current-password',
			redirect: '/@me/settings/security',
		});
		expect(result.state).toBe('github-convert:state');
		expect(result.login_url).toContain('/api/v1/auth/github/login');
	});

	it('supports an owner recovery target without a password', async () => {
		setCsrfCookie(undefined);
		let request: { input: RequestInfo | URL; init?: RequestInit } | undefined;
		const fetchMock = vi.fn<Fetch>(async (input, init) => {
			request = { input, init };
			return new Response(
				JSON.stringify({
					state: 'github-convert:state',
					expires_at: '2026-12-23T12:05:00Z',
					login_url: '/api/v1/auth/github/login?convert=github-convert%3Astate',
					user_id: '11111111-1111-1111-1111-111111111111',
					admin_initiated: true,
				}),
				{ status: 201, headers: { 'content-type': 'application/json' } }
			);
		});
		vi.stubGlobal('fetch', fetchMock);

		await beginGithubConversion(undefined, '/security', 'user id');

		expect(request?.input).toBe('/api/v1/users/user%20id/github/convert');
		expect(JSON.parse(String(request?.init?.body))).toEqual({ redirect: '/security' });
	});
});
