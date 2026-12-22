import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, ApiError, apiMultipart, hasCsrfProof } from './client';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function setCsrfCookie(value: string | undefined): void {
	vi.stubGlobal('document', {
		cookie: value === undefined ? '' : `libredev_csrf=${encodeURIComponent(value)}`,
	});
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('api CSRF proof', () => {
	it('reads the readable cookie and sends it without an introspection request', async () => {
		setCsrfCookie('csrf proof');
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ ok: true }));

		await api('/workspaces', {
			method: 'POST',
			body: { name: 'dev' },
			fetch: fetchMock,
		});

		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/workspaces');
		const init = fetchMock.mock.calls[0][1];
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('csrf proof');
	});

	it('uses the current cookie value after rotation', async () => {
		const cookie = { cookie: 'libredev_csrf=first' };
		vi.stubGlobal('document', cookie);
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ ok: true }));

		await api('/workspaces', { method: 'POST', fetch: fetchMock });
		cookie.cookie = 'libredev_csrf=second';
		await api('/workspaces', { method: 'POST', fetch: fetchMock });

		expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get('X-CSRF-Token')).toBe('first');
		expect(new Headers(fetchMock.mock.calls[1][1]?.headers).get('X-CSRF-Token')).toBe('second');
	});

	it('fails before fetch when a mutation has no CSRF cookie', async () => {
		setCsrfCookie(undefined);
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ ok: true }));

		const request = api('/workspaces', { method: 'POST', fetch: fetchMock });

		await expect(request).rejects.toMatchObject({
			status: 0,
			code: 'CSRF_TOKEN_MISSING',
		} satisfies Partial<ApiError>);
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it.each(['/bootstrap', '/auth/otp/request', '/auth/otp/change-password'])(
		'does not require an existing session proof for POST %s',
		async (path) => {
			setCsrfCookie(undefined);
			const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ ok: true }));

			await api(path, { method: 'POST', body: {}, fetch: fetchMock });

			expect(fetchMock).toHaveBeenCalledTimes(1);
			expect(new Headers(fetchMock.mock.calls[0][1]?.headers).has('X-CSRF-Token')).toBe(false);
		}
	);

	// `/auth/session` is not exempt: a signed-in visitor posting it (the
	// step-up dialog's password re-entry) rides the session cookie, which
	// the server guard counts as cookie authentication.
	it('sends the proof for POST /auth/session when a session proof exists', async () => {
		setCsrfCookie('step-up-proof');
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ mfa_required: true }, 201));

		await api('/auth/session', {
			method: 'POST',
			body: { email: 'dev@example.com', password: 'hunter2hunter2' },
			noCsrf: !hasCsrfProof(),
			fetch: fetchMock,
		});

		expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get('X-CSRF-Token')).toBe(
			'step-up-proof'
		);
	});

	it('posts /auth/session without a header when no cookie exists', async () => {
		setCsrfCookie(undefined);
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ session_token: 'ldv_at_x' }, 201));

		await api('/auth/session', {
			method: 'POST',
			body: { email: 'dev@example.com', password: 'hunter2hunter2' },
			noCsrf: !hasCsrfProof(),
			fetch: fetchMock,
		});

		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(new Headers(fetchMock.mock.calls[0][1]?.headers).has('X-CSRF-Token')).toBe(false);
	});
});

describe('apiMultipart', () => {
	it('posts FormData to /api/v1 with the CSRF proof and no manual content type', async () => {
		setCsrfCookie('multipart-proof');
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ id: 'file-1', hash: 'sha256:1' }));
		vi.stubGlobal('fetch', fetchMock);

		const form = new FormData();
		form.append('file', new Blob(['tar'], { type: 'application/x-tar' }), 'template.tar');
		const record = await apiMultipart<{ id: string; hash: string }>('/files', form);

		expect(record).toEqual({ id: 'file-1', hash: 'sha256:1' });
		const [url, init] = fetchMock.mock.calls[0];
		expect(url).toBe('/api/v1/files');
		expect(init?.method).toBe('POST');
		expect(init?.body).toBeInstanceOf(FormData);
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('multipart-proof');
		expect(new Headers(init?.headers).has('Content-Type')).toBe(false);
	});

	it('maps the spec-17 error envelope to ApiError', async () => {
		setCsrfCookie('p');
		vi.stubGlobal(
			'fetch',
			vi.fn(async () =>
				jsonResponse(
					{ message: 'Invalid request.', detail: 'bad archive', code: 'VALIDATION' },
					400
				)
			)
		);

		await expect(apiMultipart('/files', new FormData())).rejects.toMatchObject({
			status: 400,
			detail: 'bad archive',
		});
	});
});
