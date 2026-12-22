import { afterEach, describe, expect, it, vi } from 'vitest';

// The svelte-query barrel ships .svelte components that the node test
// environment cannot load; bootstrap itself only needs the module stubbed.
vi.mock('@tanstack/svelte-query', () => ({ queryOptions: (options: unknown) => options }));

const { bootstrap, authorizationCheckQueryOptions } = await import('./auth');

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('bootstrap', () => {
	it('sends the setup token in the request body (decision C11)', async () => {
		const fetchMock = vi.fn<Fetch>(
			async () =>
				new Response(
					JSON.stringify({
						user: { id: 'u1', email: 'admin@example.com', username: 'admin' },
						session_token: 'tok',
					}),
					{ status: 201, headers: { 'Content-Type': 'application/json' } }
				)
		);
		vi.stubGlobal('fetch', fetchMock);

		await bootstrap({
			email: 'admin@example.com',
			username: 'admin',
			password: 'longenough',
			setup_token: 'one-time-token',
		});

		expect(fetchMock).toHaveBeenCalledOnce();
		const [url, init] = fetchMock.mock.calls[0];
		expect(String(url)).toContain('/bootstrap');
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toMatchObject({
			email: 'admin@example.com',
			username: 'admin',
			setup_token: 'one-time-token',
		});
	});
});

describe('authorizationCheckQueryOptions', () => {
	it('translates the check to the pinned server contract in both directions', async () => {
		const fetchMock = vi.fn<Fetch>(
			async () =>
				new Response(JSON.stringify({ allow: true, reason: "role 'owner'" }), {
					status: 200,
					headers: { 'Content-Type': 'application/json' },
				})
		);
		vi.stubGlobal('fetch', fetchMock);
		// A session POST rides the double-submit proof, so the client reads
		// the readable CSRF cookie before sending.
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });

		const options = authorizationCheckQueryOptions({ action: 'read', resource: 'template' });
		const queryFn = options.queryFn;
		if (typeof queryFn !== 'function') throw new Error('queryOptions lost its queryFn');
		// The stubbed queryOptions keeps the real type, whose context the
		// identity mock never fills; only queryKey is read on this path.
		const context = { queryKey: options.queryKey } as unknown as Parameters<typeof queryFn>[0];
		const result = await queryFn(context);

		const [, init] = fetchMock.mock.calls[0];
		expect(JSON.parse(String(init?.body))).toEqual({
			action: 'read',
			resource_type: 'template',
		});
		expect(result).toEqual({ allowed: true, reason: "role 'owner'" });
	});
});
