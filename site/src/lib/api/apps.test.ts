import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	createApp,
	deleteApp,
	getApp,
	listApps,
	mintAppHostToken,
	updateApp,
	type RegisterBody,
	type UpdateBody,
} from './apps';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function stubFetch(response: Response) {
	const fetchMock = vi.fn<Fetch>(async () => response);
	vi.stubGlobal('fetch', fetchMock);
	return fetchMock;
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('workspace app management API mirrors', () => {
	it('lists the { apps } envelope and encodes the agent id', async () => {
		const app = { id: 'app-1', slug: 'hub' };
		const fetchMock = stubFetch(jsonResponse({ apps: [app] }));

		await expect(listApps('agent id')).resolves.toEqual([app]);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/agents/agent%20id/apps');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('GET');
	});

	it('reads one app detail with an encoded slug', async () => {
		const fetchMock = stubFetch(jsonResponse({ id: 'app-1', slug: 'hub' }));

		await getApp('agent-1', 'hub/app');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/agents/agent-1/apps/hub%2Fapp');
	});

	it('posts the complete RegisterBody without adding update-only fields', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = stubFetch(jsonResponse({ id: 'app-1', slug: 'hub' }, 201));
		const input: RegisterBody = {
			slug: 'hub',
			display_name: 'Hub',
			icon: '/hub.svg',
			command: 'hub serve',
			url: 'http://127.0.0.1:8080',
			external: true,
			subdomain: true,
			healthcheck: { url: '/healthz', interval_ms: 30_000, threshold: 3 },
			headers: { Authorization: 'write-only' },
			tooltip: 'Workspace hub',
			hidden: false,
			open_in: 'tab',
		};

		await createApp('agent-1', input);
		const init = fetchMock.mock.calls[0][1];
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/agents/agent-1/apps');
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual(input);
		expect(JSON.parse(String(init?.body))).not.toHaveProperty('share_level');
		expect(JSON.parse(String(init?.body))).not.toHaveProperty('group');
		expect(JSON.parse(String(init?.body))).not.toHaveProperty('enabled');
	});

	it('patches sharing, healthcheck, display, grouping, visibility, and enablement', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = stubFetch(jsonResponse({ id: 'app-1', slug: 'hub' }));
		const input: UpdateBody = {
			display_name: 'Hub renamed',
			icon: '/new-hub.svg',
			share_level: 'organization',
			healthcheck: { url: '/ready', interval_ms: 15_000, threshold: 2 },
			open_in: 'window',
			hidden: true,
			tooltip: 'Updated tooltip',
			group: null,
			enabled: false,
		};

		await updateApp('agent-1', 'hub', input);
		const init = fetchMock.mock.calls[0][1];
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/agents/agent-1/apps/hub');
		expect(init?.method).toBe('PATCH');
		expect(JSON.parse(String(init?.body))).toEqual(input);
	});

	it('deletes the exact app coordinate and accepts 204', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = stubFetch(new Response(null, { status: 204 }));

		await expect(deleteApp('agent-1', 'hub')).resolves.toBeUndefined();
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/agents/agent-1/apps/hub');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('DELETE');
	});

	it('surfaces the API error envelope and field validation details', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		stubFetch(
			jsonResponse(
				{
					message: 'share_level exceeds the template maximum',
					code: 'VALIDATION_ERROR',
					validations: [{ field: 'share_level', detail: 'invalid value' }],
				},
				400
			)
		);

		await expect(updateApp('agent-1', 'hub', { share_level: 'public' })).rejects.toMatchObject({
			status: 400,
			message: 'share_level exceeds the template maximum',
			validations: [{ field: 'share_level', detail: 'invalid value' }],
		});
	});

	it('preserves the completed host-token request contract', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = stubFetch(jsonResponse({ host_token: 'signed' }));

		await expect(mintAppHostToken('hub.apps.example.test')).resolves.toEqual({
			host_token: 'signed',
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/apps/host-token');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			host: 'hub.apps.example.test',
		});
	});
});
