import { afterEach, describe, expect, it, vi } from 'vitest';

import { getOAuth2ProviderSettings, updateOAuth2ProviderSettings } from './oauth2';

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

describe('oauth2 provider settings API contract', () => {
	it('reads the switches from the mounted settings route', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ enable: false, allow_dynamic_registration: false })
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(getOAuth2ProviderSettings()).resolves.toEqual({
			enable: false,
			allow_dynamic_registration: false,
		});
		expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/oauth2/settings');
		expect(fetchMock.mock.calls[0][1]?.method ?? 'GET').toBe('GET');
	});

	it('writes both switches in one document through a CSRF-guarded PUT', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ enable: true, allow_dynamic_registration: false })
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(
			updateOAuth2ProviderSettings({ enable: true, allow_dynamic_registration: false })
		).resolves.toEqual({ enable: true, allow_dynamic_registration: false });

		const [url, init] = fetchMock.mock.calls[0];
		expect(String(url)).toBe('/api/v1/oauth2/settings');
		expect(init?.method).toBe('PUT');
		expect(JSON.parse(String(init?.body))).toEqual({
			enable: true,
			allow_dynamic_registration: false,
		});
		// The pair is sent whole: a torn write could otherwise leave
		// registration on with the provider off.
		expect(Object.keys(JSON.parse(String(init?.body))).sort()).toEqual([
			'allow_dynamic_registration',
			'enable',
		]);
	});

	it('surfaces the server denial instead of optimistically flipping', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse({ message: 'Forbidden', code: 'FORBIDDEN', request_id: 'r1' }, 403)
			)
		);

		await expect(
			updateOAuth2ProviderSettings({ enable: true, allow_dynamic_registration: true })
		).rejects.toMatchObject({ status: 403 });
	});
});
