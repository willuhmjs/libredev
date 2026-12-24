import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	DeviceExchangeError,
	SLOW_DOWN_STEP_SECS,
	beginDeviceLink,
	deviceBeginUrl,
	deviceLinkHref,
	exchangeDeviceCode,
	nextIntervalSecs,
	pollOutcome,
} from './device-auth';
import { ApiError } from './client';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

const deviceBody = {
	device_code: 'provider-code',
	user_code: 'WDJB-MJHT',
	verification_uri: 'https://github.com/login/device',
	verification_uri_complete: 'https://github.com/login/device?user_code=WDJB-MJHT',
	expires_in: 900,
	interval: 5,
};

afterEach(() => {
	vi.unstubAllGlobals();
});

function envelope(detail: string): Response {
	return jsonResponse({ message: 'Device flow state.', code: 'VALIDATION', detail }, 400);
}

describe('device-link API', () => {
	it('begins a device flow against the provider path with the redirect', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(deviceBody));
		vi.stubGlobal('fetch', fetchMock);
		const device = await beginDeviceLink('github', '/workspaces?tab=x');
		expect(fetchMock).toHaveBeenCalledWith(
			'/api/v1/external-auth/github/device?redirect=%2Fworkspaces%3Ftab%3Dx',
			expect.objectContaining({ method: 'GET', credentials: 'include' })
		);
		expect(device.user_code).toBe('WDJB-MJHT');
		expect(device.interval).toBe(5);
	});

	it('exchanges the device code and returns the server redirect', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ redirect: '/@me/settings/external-auth?provider=github&external_auth=linked' })
		);
		vi.stubGlobal('fetch', fetchMock);
		const result = await exchangeDeviceCode('github', 'provider-code');
		const [url, init] = fetchMock.mock.calls[0];
		expect(url).toBe('/api/v1/external-auth/github/device');
		expect(init?.method).toBe('POST');
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('proof');
		expect(JSON.parse(String(init?.body))).toEqual({ device_code: 'provider-code' });
		expect(result.redirect).toContain('external_auth=linked');
	});

	it('maps every RFC 8628 envelope detail onto the poll state machine', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => envelope(DeviceExchangeError.AuthorizationPending));
		vi.stubGlobal('fetch', fetchMock);
		const pending = await exchangeDeviceCode('github', 'x').catch((error: unknown) => error);
		expect(pending).toBeInstanceOf(ApiError);
		expect(pollOutcome(pending)).toBe('pending');
		expect(
			pollOutcome(new ApiError(400, { message: 'x', detail: DeviceExchangeError.SlowDown }))
		).toBe('slow_down');
		expect(
			pollOutcome(new ApiError(400, { message: 'x', detail: DeviceExchangeError.ExpiredToken }))
		).toBe('expired');
		expect(
			pollOutcome(new ApiError(400, { message: 'x', detail: DeviceExchangeError.AccessDenied }))
		).toBe('denied');
		expect(
			pollOutcome(new ApiError(400, { message: 'x', detail: DeviceExchangeError.InvalidGrant }))
		).toBe('fatal');
		expect(pollOutcome(new ApiError(500, { message: 'boom' }))).toBe('fatal');
		// A raw network throw while waiting on a human must not kill the poll.
		expect(pollOutcome(new TypeError('failed to fetch'))).toBe('pending');
	});

	it('raises the interval on slow_down and holds it otherwise', () => {
		expect(nextIntervalSecs('slow_down', 5)).toBe(5 + SLOW_DOWN_STEP_SECS);
		expect(nextIntervalSecs('pending', 10)).toBe(10);
		expect(nextIntervalSecs('expired', 10)).toBe(10);
	});

	it('builds page and endpoint links per provider', () => {
		expect(deviceLinkHref('git lab', '/workspaces')).toBe(
			'/login/device?provider=git%20lab&redirect=%2Fworkspaces'
		);
		expect(deviceBeginUrl('gitea')).toBe('/api/v1/external-auth/gitea/device');
	});
});
