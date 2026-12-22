import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	deleteDevcontainer,
	devcontainerStatus,
	listAgentDevcontainers,
	recreateDevcontainer,
	watchAgentDevcontainers,
	type Devcontainer,
} from './devcontainers';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function container(overrides: Record<string, unknown> = {}) {
	return {
		id: 'dc-id',
		workspace_id: 'ws-id',
		parent_agent_id: 'parent-agent-id',
		agent_id: 'child-agent-id',
		name: 'app',
		workspace_folder: '/home/libredev/app',
		config_path: '/home/libredev/app/.devcontainer/devcontainer.json',
		image: 'mcr.microsoft.com/devcontainers/base:bookworm',
		status: 'running',
		error: '',
		dirty: false,
		forward_ports: [3000],
		created_at: '2026-01-01T00:00:00Z',
		updated_at: '2026-01-02T00:00:00Z',
		...overrides,
	};
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('devcontainer list contract', () => {
	it('unwraps the {devcontainers: []} envelope from the parent-agent route', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ devcontainers: [container()] }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(listAgentDevcontainers('parent id')).resolves.toMatchObject([
			{ id: 'dc-id', agent_id: 'child-agent-id', name: 'app' },
		]);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/agents/parent%20id/devcontainers');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('GET');
	});

	it('reads a missing envelope or empty list as no children', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ devcontainers: [] }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(listAgentDevcontainers('parent-id')).resolves.toEqual([]);

		const bare = vi.fn<Fetch>(async () => jsonResponse({}));
		vi.stubGlobal('fetch', bare);
		await expect(listAgentDevcontainers('parent-id')).resolves.toEqual([]);
	});

	it('surfaces the spec-17 envelope on refusals (403 without workspace update)', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse(
					{ message: 'Forbidden.', detail: 'workspace update required', code: 'FORBIDDEN' },
					403
				)
			)
		);

		await expect(listAgentDevcontainers('parent-id')).rejects.toMatchObject({
			status: 403,
			code: 'FORBIDDEN',
		});
	});
});

describe('devcontainer action verbs', () => {
	it('recreates through POST and reads back the starting row (no request body)', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(container({ status: 'starting' })));
		vi.stubGlobal('fetch', fetchMock);

		const started = await recreateDevcontainer('parent id', 'dc id');

		expect(started.status).toBe('starting');
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/agents/parent%20id/devcontainers/dc%20id/recreate'
		);
		const init = fetchMock.mock.calls[0][1];
		expect(init?.method).toBe('POST');
		expect(init?.body).toBeUndefined();
		expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe('proof');
	});

	it('deletes stop-first and resolves undefined on the 204', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => new Response(null, { status: 204 }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(deleteDevcontainer('parent-id', 'dc id')).resolves.toBeUndefined();
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/agents/parent-id/devcontainers/dc%20id');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('DELETE');
		expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get('X-CSRF-Token')).toBe('proof');
	});

	it('maps daemon loss to the LDC01 503 the caller renders inline', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse(
					{
						message: 'Docker daemon unreachable.',
						detail: 'the Docker socket at /var/run/docker.sock is not responding',
						code: 'LDC01',
					},
					503
				)
			)
		);

		await expect(recreateDevcontainer('parent-id', 'dc-id')).rejects.toMatchObject({
			status: 503,
			code: 'LDC01',
		});
	});
});

describe('watchAgentDevcontainers', () => {
	it('opens the SSE watch route and delivers only devcontainer frames as rows', async () => {
		const encoder = new TextEncoder();
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				controller.enqueue(
					encoder.encode(
						`event: devcontainer\ndata: ${JSON.stringify(container({ status: 'stopping' }))}\n\n`
					)
				);
				controller.enqueue(encoder.encode('event: something_else\ndata: {"ignore":true}\n\n'));
				controller.enqueue(encoder.encode('event: devcontainer\ndata: not json\n\n'));
				controller.close();
			},
		});
		const fetchMock = vi.fn<Fetch>(async (_input, init) => {
			if ((init?.signal as AbortSignal | undefined)?.aborted) {
				throw new Error('aborted');
			}
			return new Response(stream, { status: 200 });
		});

		const rows: Devcontainer[] = [];
		let resolveFirst!: (row: Devcontainer) => void;
		const first = new Promise<Devcontainer>((resolve) => {
			resolveFirst = resolve;
		});
		const handle = watchAgentDevcontainers(
			'parent id',
			{
				onDevcontainer: (row) => {
					rows.push(row);
					resolveFirst(row);
				},
			},
			{ fetch: fetchMock }
		);

		try {
			await expect(first).resolves.toMatchObject({ id: 'dc-id', status: 'stopping' });
			await new Promise((resolve) => setTimeout(resolve, 0));
			expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/agents/parent%20id/devcontainers/watch');
			expect(rows).toHaveLength(1);
		} finally {
			handle.close();
		}
	});
});

describe('devcontainerStatus', () => {
	it('maps the spec-16 vocabulary and folds anything else to unknown', () => {
		expect(devcontainerStatus('starting')).toBe('starting');
		expect(devcontainerStatus('running')).toBe('running');
		expect(devcontainerStatus('stopping')).toBe('stopping');
		expect(devcontainerStatus('stopped')).toBe('stopped');
		expect(devcontainerStatus('deleting')).toBe('deleting');
		expect(devcontainerStatus('error')).toBe('error');
		expect(devcontainerStatus('something_new')).toBe('unknown');
	});
});
