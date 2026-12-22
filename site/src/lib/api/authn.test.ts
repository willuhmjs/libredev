import { afterEach, describe, expect, it, vi } from 'vitest';
import { changePassword, redeemOneTimePasscode, requestOneTimePasscode } from './authn';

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
