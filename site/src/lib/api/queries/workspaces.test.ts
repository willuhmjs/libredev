import { afterEach, describe, expect, it, vi } from 'vitest';

// The svelte-query barrel ships .svelte components that the node test
// environment cannot load; these query factories only need queryOptions to
// pass their options through unchanged.
vi.mock('@tanstack/svelte-query', () => ({ queryOptions: (options: unknown) => options }));

const {
	allWorkspacesQueryOptions,
	buildParametersQueryOptions,
	followWorkspaceAgentEvents,
	invalidateWorkspaceQueries,
	updateWorkspaceMutationOptions,
	workspaceAgentEventsFollowStatus,
	workspaceBuildByNumQueryOptions,
	workspaceKeys,
} = await import('./workspaces');

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

interface QueryOptionsLike {
	queryKey: readonly unknown[];
	queryFn: (context: unknown) => Promise<unknown>;
}

interface MutationOptionsLike {
	mutationKey: readonly unknown[];
	mutationFn: (input: { name: string }) => Promise<unknown>;
}

function jsonResponse(body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status: 200,
		headers: { 'Content-Type': 'application/json' },
	});
}

function optionsFor(workspaceId: string, buildNum: number): QueryOptionsLike {
	return workspaceBuildByNumQueryOptions(workspaceId, buildNum) as unknown as QueryOptionsLike;
}

afterEach(() => {
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

describe('allWorkspacesQueryOptions', () => {
	it('scopes the complete cursor walk to workspaces owned by the caller', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ items: [], next_cursor: null }));
		vi.stubGlobal('fetch', fetchMock);
		const options = allWorkspacesQueryOptions() as unknown as QueryOptionsLike;

		await expect(options.queryFn({})).resolves.toEqual([]);

		expect(options.queryKey).toEqual([...workspaceKeys.list(), 'all', 'owner', 'me']);
		const url = new URL(String(fetchMock.mock.calls[0][0]), 'http://control.test');
		expect(url.searchParams.get('owner')).toBe('me');
		expect(url.searchParams.get('limit')).toBe('255');
	});
});

describe('workspaceBuildByNumQueryOptions', () => {
	it('resolves the number, then returns the resource-bearing build detail', async () => {
		const fetchMock = vi.fn<Fetch>(async (input) => {
			const path = String(input);
			if (path === '/api/v1/workspaces/workspace-id/builds') {
				return jsonResponse([{ id: 'build-id', build_number: 7 }]);
			}
			if (path === '/api/v1/builds/build-id') {
				return jsonResponse({
					id: 'build-id',
					build_number: 7,
					resources: [
						{
							id: 'resource-id',
							name: 'Projected resource',
							agents: [{ id: 'agent-id', name: 'Projected agent' }],
						},
					],
				});
			}
			throw new Error(`Unexpected request: ${path}`);
		});
		vi.stubGlobal('fetch', fetchMock);

		const result = (await optionsFor('workspace-id', 7).queryFn({})) as {
			id: string;
			resources: Array<{ name: string; agents: Array<{ name: string }> }>;
		};

		expect(result).toMatchObject({
			id: 'build-id',
			resources: [{ name: 'Projected resource', agents: [{ name: 'Projected agent' }] }],
		});
		expect(fetchMock.mock.calls.map((call) => String(call[0]))).toEqual([
			'/api/v1/workspaces/workspace-id/builds',
			'/api/v1/builds/build-id',
		]);
	});

	it('does not mistake resources on a list row for the detail projection', async () => {
		const fetchMock = vi.fn<Fetch>(async (input) => {
			const path = String(input);
			if (path === '/api/v1/workspaces/workspace-id/builds') {
				return jsonResponse([
					{
						id: 'build-id',
						build_number: 7,
						resources: [{ id: 'list-resource', name: 'List-only resource' }],
					},
				]);
			}
			if (path === '/api/v1/builds/build-id') {
				return jsonResponse({ id: 'build-id', build_number: 7 });
			}
			throw new Error(`Unexpected request: ${path}`);
		});
		vi.stubGlobal('fetch', fetchMock);

		const result = await optionsFor('workspace-id', 7).queryFn({});

		expect(result).toEqual({ id: 'build-id', build_number: 7 });
		expect(result).not.toHaveProperty('resources');
	});
});

describe('updateWorkspaceMutationOptions', () => {
	it('uses the workspace-scoped PATCH mutation and rename body', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ id: 'ws id', name: 'dev-2' }));
		vi.stubGlobal('fetch', fetchMock);
		const options = updateWorkspaceMutationOptions('ws id') as unknown as MutationOptionsLike;

		await options.mutationFn({ name: 'dev-2' });

		expect(options.mutationKey).toEqual([...workspaceKeys.all, 'update', 'ws id']);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/workspaces/ws%20id');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('PATCH');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({ name: 'dev-2' });
	});

	it('fails closed when the workspace id is missing', () => {
		const options = updateWorkspaceMutationOptions(undefined) as unknown as MutationOptionsLike;
		expect(() => options.mutationFn({ name: 'dev-2' })).toThrow('Missing workspace id');
	});
});

describe('invalidateWorkspaceQueries', () => {
	it('invalidates the shared workspace cache root', async () => {
		const invalidateQueries = vi.fn(async () => undefined);
		await invalidateWorkspaceQueries({ invalidateQueries } as never);
		expect(invalidateQueries).toHaveBeenCalledWith({ queryKey: workspaceKeys.all });
	});
});

describe('buildParametersQueryOptions', () => {
	it('reads only the selected build and stays disabled without one', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([{ name: 'region', value: '<redacted>' }])
		);
		vi.stubGlobal('fetch', fetchMock);
		const options = buildParametersQueryOptions('build/7') as unknown as QueryOptionsLike;

		await expect(options.queryFn({})).resolves.toEqual([{ name: 'region', value: '<redacted>' }]);
		expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/builds/build%2F7/parameters');
		expect(
			(buildParametersQueryOptions(undefined) as unknown as { enabled: boolean }).enabled
		).toBe(false);
	});
});

describe('followWorkspaceAgentEvents', () => {
	function sseTransport() {
		let controller!: ReadableStreamDefaultController<Uint8Array>;
		const stream = new ReadableStream<Uint8Array>({
			start(c) {
				controller = c;
			},
		});
		const encoder = new TextEncoder();
		return {
			response: new Response(stream, {
				status: 200,
				headers: { 'Content-Type': 'text/event-stream' },
			}),
			push(text: string) {
				controller.enqueue(encoder.encode(text));
			},
		};
	}

	it('invalidates the workspace cache on every agent frame and on resync', async () => {
		vi.useFakeTimers();
		const stream = sseTransport();
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(stream.response)
			// Resync reconnect: an unmounted route degrades to polling.
			.mockResolvedValue(new Response('{}', { status: 404 }));
		vi.stubGlobal('fetch', fetchMock);
		const invalidateQueries = vi.fn(async () => undefined);
		followWorkspaceAgentEvents('ws/1', { invalidateQueries } as never);
		await vi.advanceTimersByTimeAsync(0);
		expect(String(fetchMock.mock.calls[0]?.[0])).toBe(
			'/api/v1/workspaces/ws%2F1/agent-events'
		);
		expect(workspaceAgentEventsFollowStatus('ws/1')).toBe('live');

		// Hello and close frames are wakes for the agent projection: the
		// cache is invalidated, never patched (spec 21 rule 1).
		stream.push('event: agent\nid: 018f1\ndata: {"cause":"hello","connected":true}\n\n');
		await vi.advanceTimersByTimeAsync(0);
		expect(invalidateQueries).toHaveBeenCalledWith({ queryKey: workspaceKeys.all });
		stream.push('event: agent\nid: 018f2\ndata: {"cause":"close","connected":false}\n\n');
		await vi.advanceTimersByTimeAsync(0);
		expect(invalidateQueries).toHaveBeenCalledTimes(2);

		// Terminal resync (reconnect revocation, drain, ...): invalidate
		// once more and re-establish from scratch after the backoff
		// (`backoffDelayMs(1)` = 500 ms on the post-resync reconnect).
		stream.push('event: resync\ndata: {"reason":"workspace-changed"}\n\n');
		await vi.advanceTimersByTimeAsync(0);
		expect(invalidateQueries).toHaveBeenCalledTimes(3);
		await vi.advanceTimersByTimeAsync(500);
		await vi.advanceTimersByTimeAsync(0);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		// The observation cursor is deliberately not persisted or resumed:
		// the watch replays current state on any reconnect.
		const resumeHeaders = new Headers(
			(fetchMock.mock.calls[1]?.[1] as RequestInit | undefined)?.headers
		);
		expect(resumeHeaders.get('Last-Event-ID')).toBeNull();

		followWorkspaceAgentEvents(null, { invalidateQueries } as never);
		expect(workspaceAgentEventsFollowStatus('ws/1')).toBe('idle');
	});

	it('follows one workspace idempotently and stops cleanly on null', () => {
		vi.useFakeTimers();
		// 404 everywhere: feature-detected polling fallback, no reconnect.
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValue(new Response('{}', { status: 404 }));
		vi.stubGlobal('fetch', fetchMock);
		const invalidateQueries = vi.fn(async () => undefined);
		const client = { invalidateQueries } as never;
		followWorkspaceAgentEvents('ws-a', client);
		followWorkspaceAgentEvents('ws-a', client);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		followWorkspaceAgentEvents(null, client);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(workspaceAgentEventsFollowStatus('ws-a')).toBe('idle');
	});
});
