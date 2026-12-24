import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	beginPasskeyLogin,
	beginPasskeyRegistration,
	beginPendingPasskeyMfa,
	deletePasskey,
	finishPasskeyRegistration,
	getMfaStatus,
	verifyMfaCode,
} from './mfa';
import { ApiError } from './client';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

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

function mockFetch(response: Response): ReturnType<typeof vi.fn<Fetch>> {
	const fetchMock = vi.fn<Fetch>(async () => response);
	vi.stubGlobal('fetch', fetchMock);
	return fetchMock;
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('TOTP verification', () => {
	it('posts the code with the CSRF proof when a full session is present', async () => {
		setCsrfCookie('proof');
		const fetchMock = mockFetch(
			jsonResponse({ session_token: 'ldv_at_x', recovery_codes: ['AAAAA-BBBBB-CCCCC'] })
		);

		await expect(verifyMfaCode('123456')).resolves.toMatchObject({
			recovery_codes: ['AAAAA-BBBBB-CCCCC'],
		});

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/auth/mfa/verify');
		const init = fetchMock.mock.calls[0][1];
		expect(JSON.parse(String(init?.body))).toEqual({ code: '123456' });
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('proof');
	});

	it('posts without the header from a pending session, which has no CSRF cookie', async () => {
		setCsrfCookie(undefined);
		const fetchMock = mockFetch(jsonResponse({ session_token: 'ldv_at_x' }));

		await verifyMfaCode('654321');

		const init = fetchMock.mock.calls[0][1];
		expect(new Headers(init?.headers).has('X-CSRF-Token')).toBe(false);
	});

	it('surfaces the rejected-code envelope', async () => {
		setCsrfCookie('proof');
		mockFetch(jsonResponse({ message: 'That code was not accepted.', code: 'UNAUTHORIZED' }, 401));

		await expect(verifyMfaCode('000000')).rejects.toMatchObject({
			status: 401,
			message: 'That code was not accepted.',
		});
	});
});

describe('usernameless passkey login', () => {
	it('begins without any CSRF proof (public route)', async () => {
		setCsrfCookie(undefined);
		const fetchMock = mockFetch(
			jsonResponse({ challenge: { challenge: 'AAA' }, ceremony_id: 'c1' })
		);

		await beginPasskeyLogin();

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/auth/passkey/begin');
		expect(new Headers(fetchMock.mock.calls[0][1]?.headers).has('X-CSRF-Token')).toBe(false);
	});
});

describe('passkey enrollment', () => {
	it('sends the serialized credential, nickname, and transports to finish', async () => {
		setCsrfCookie('proof');
		const fetchMock = mockFetch(jsonResponse({ id: 'p1', nickname: 'office key' }, 201));

		await finishPasskeyRegistration({
			ceremony_id: 'c1',
			credential: { id: 'AAEC', type: 'public-key' },
			nickname: 'office key',
			transports: ['usb'],
		});

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/auth/webauthn/passkeys/finish');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			ceremony_id: 'c1',
			credential: { id: 'AAEC', type: 'public-key' },
			nickname: 'office key',
			transports: ['usb'],
		});
	});

	it('raises the parsed step-up challenge from the 428 envelope', async () => {
		setCsrfCookie('proof');
		mockFetch(
			jsonResponse(
				{
					message: 'Re-authenticate to register a passkey; your last sign-in is too old.',
					code: 'PRECONDITION_REQUIRED',
					challenge: { reason: 'passkey_enrollment', methods: ['password'], max_age_secs: 600 },
				},
				428
			)
		);

		await expect(beginPasskeyRegistration()).rejects.toMatchObject({
			status: 428,
			code: 'PRECONDITION_REQUIRED',
			challenge: { reason: 'passkey_enrollment', methods: ['password'], max_age_secs: 600 },
		} satisfies Partial<ApiError>);
	});
});

describe('security surface reads and deletes', () => {
	it('reads the MFA status', async () => {
		setCsrfCookie('proof');
		const fetchMock = mockFetch(jsonResponse({ totp_enabled: true, passkeys: 0 }));

		await getMfaStatus();

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/auth/mfa/status');
	});

	it('deletes one passkey by id', async () => {
		setCsrfCookie('proof');
		const fetchMock = vi.fn<Fetch>(async () => new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', fetchMock);

		await deletePasskey('p 1');

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/auth/webauthn/passkeys/p%201');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('DELETE');
	});

	it('raises the factor-removal step-up challenge from a stale session', async () => {
		// The retry contract: `withStepUpRetry` replays the delete only when
		// the rejection carries the 428 envelope with its challenge, so the
		// error must survive `deletePasskey` intact (same shape enrollment
		// and TOTP disable produce).
		setCsrfCookie('proof');
		mockFetch(
			jsonResponse(
				{
					message: 'Re-authenticate to remove this factor; your last sign-in is too old.',
					code: 'PRECONDITION_REQUIRED',
					challenge: { reason: 'factor_removal', methods: ['password'], max_age_secs: 600 },
				},
				428
			)
		);

		await expect(deletePasskey('p1')).rejects.toMatchObject({
			status: 428,
			code: 'PRECONDITION_REQUIRED',
			challenge: { reason: 'factor_removal', methods: ['password'], max_age_secs: 600 },
		} satisfies Partial<ApiError>);
	});

	it('begins the pending-MFA passkey ceremony without CSRF when pending', async () => {
		setCsrfCookie(undefined);
		const fetchMock = mockFetch(jsonResponse({ challenge: {}, ceremony_id: 'c2' }));

		await beginPendingPasskeyMfa();

		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/auth/mfa/passkey/begin');
		expect(new Headers(fetchMock.mock.calls[0][1]?.headers).has('X-CSRF-Token')).toBe(false);
	});
});
