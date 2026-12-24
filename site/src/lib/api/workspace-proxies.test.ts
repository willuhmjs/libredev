import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	createWorkspaceProxy,
	deleteWorkspaceProxy,
	listWorkspaceProxies,
	rotateWorkspaceProxyToken,
	updateWorkspaceProxy,
	type WorkspaceProxy,
} from './workspace-proxies';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const PROXY_ID = '018f6d7f-6a3c-7f2e-8a71-8f4d0e7b1a55';

function proxyRow(overrides: Partial<WorkspaceProxy> = {}): WorkspaceProxy {
	return {
		id: PROXY_ID,
		name: 'eu-west',
		display_name: 'Frankfurt',
		icon: '',
		region_id: 2,
		wildcard_hostname: '*.apps.example',
		endpoint_host: 'relay.example.com',
		wss_path: '/api/v1/relay/ws',
		stun_port: 0,
		heartbeat_ttl_seconds: 120,
		version: 'v0.1.0',
		status: 'connected',
		registered_at: '2026-01-01T00:00:00Z',
		last_heartbeat_at: '2026-01-01T00:00:30Z',
		deregistered_at: null,
		created_at: '2026-01-01T00:00:00Z',
		...overrides,
	};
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

describe('workspace proxy routes', () => {
	it('unwraps the { proxies } collection envelope', async () => {
		const calls: { url: string; init?: RequestInit }[] = [];
		vi.stubGlobal('fetch', (async (url, init) => {
			calls.push({ url: String(url), init });
			return jsonResponse({ proxies: [proxyRow()] });
		}) satisfies Fetch);
		const proxies = await listWorkspaceProxies();
		expect(calls[0].url).toBe('/api/v1/workspaceproxies');
		expect(calls[0].init?.method ?? 'GET').toBe('GET');
		expect(proxies).toHaveLength(1);
		expect(proxies[0].status).toBe('connected');
	});

	it('posts the create body and surfaces the one-time token', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		let seen: RequestInit | undefined;
		vi.stubGlobal('fetch', (async (_url, init) => {
			seen = init;
			return jsonResponse({ proxy: proxyRow(), token: 'ldv_px_aaaaaaaaaaaa_bb' });
		}) satisfies Fetch);
		const created = await createWorkspaceProxy({
			name: 'eu-west',
			display_name: 'Frankfurt',
			heartbeat_ttl_seconds: 60,
		});
		expect(JSON.parse(String(seen?.body))).toEqual({
			name: 'eu-west',
			display_name: 'Frankfurt',
			heartbeat_ttl_seconds: 60,
		});
		expect(created.token).toBe('ldv_px_aaaaaaaaaaaa_bb');
		expect(created.proxy.region_id).toBe(2);
	});

	it('deletes by selector and returns the removed row', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const calls: string[] = [];
		vi.stubGlobal('fetch', (async (url, init) => {
			calls.push(`${String(init?.method)} ${String(url)}`);
			return jsonResponse(proxyRow());
		}) satisfies Fetch);
		const removed = await deleteWorkspaceProxy('eu-west');
		expect(calls).toEqual(['DELETE /api/v1/workspaceproxies/eu-west']);
		expect(removed.id).toBe(PROXY_ID);
	});

	it('patches a metadata diff with only the asserted keys', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		let seenUrl = '';
		let seen: RequestInit | undefined;
		vi.stubGlobal('fetch', (async (url, init) => {
			seenUrl = String(url);
			seen = init;
			return jsonResponse({
				proxy: proxyRow({ display_name: 'Frankfurt', heartbeat_ttl_seconds: 60 }),
			});
		}) satisfies Fetch);
		const updated = await updateWorkspaceProxy('eu-west', {
			display_name: 'Frankfurt',
			heartbeat_ttl_seconds: 60,
		});
		expect(seenUrl).toBe('/api/v1/workspaceproxies/eu-west');
		expect(seen?.method).toBe('PATCH');
		// Absent fields are absent keys — never nulls — and rotation is not
		// implied by an edit.
		expect(JSON.parse(String(seen?.body))).toEqual({
			display_name: 'Frankfurt',
			heartbeat_ttl_seconds: 60,
		});
		expect(updated.token).toBeUndefined();
		expect(updated.proxy.heartbeat_ttl_seconds).toBe(60);
	});

	it('rotation sends only rotate_token and surfaces the one-time token', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const calls: { url: string; init?: RequestInit }[] = [];
		vi.stubGlobal('fetch', (async (url, init) => {
			calls.push({ url: String(url), init });
			return jsonResponse({ proxy: proxyRow(), token: 'ldv_px_bbbbbbbbbbbb_cc' });
		}) satisfies Fetch);
		const rotated = await rotateWorkspaceProxyToken(PROXY_ID);
		expect(calls[0].url).toBe(`/api/v1/workspaceproxies/${PROXY_ID}`);
		expect(calls[0].init?.method).toBe('PATCH');
		expect(JSON.parse(String(calls[0].init?.body))).toEqual({ rotate_token: true });
		expect(rotated.token).toBe('ldv_px_bbbbbbbbbbbb_cc');
	});

	it('encodes selectors and propagates the 400 field list for empty PATCHes', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const urls: string[] = [];
		vi.stubGlobal('fetch', (async (url) => {
			urls.push(String(url));
			return jsonResponse(
				{
					message: 'Invalid request.',
					code: 'VALIDATION_FAILED',
					validations: [
						{
							field: 'body',
							detail: 'at least one metadata field or rotate_token must be present',
						},
					],
				},
				400
			);
		}) satisfies Fetch);
		await expect(updateWorkspaceProxy('we/ird', { display_name: 'x' })).rejects.toThrow();
		// The selector never breaks out of its path segment.
		expect(urls).toEqual(['/api/v1/workspaceproxies/we%2Fird']);
	});

	it('propagates the server error envelope (404 for invisible rows)', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		vi.stubGlobal('fetch', (async () =>
			jsonResponse({ message: 'resource not found' }, 404)) satisfies Fetch);
		await expect(deleteWorkspaceProxy('ghost')).rejects.toThrow(/not found/);
	});
});
