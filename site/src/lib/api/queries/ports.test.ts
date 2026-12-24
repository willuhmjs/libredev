import { QueryClient } from '@tanstack/svelte-query';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	deletePortShareMutationOptions,
	followListeningPorts,
	listeningPortsFollowStatus,
	listeningPortsQueryOptions,
	portSharesKeys,
	portSharesQueryOptions,
	releaseListeningPorts,
	upsertPortShareMutationOptions,
	PORTS_FALLBACK_POLL_MS,
	PORTS_LIVE_SAFETY_POLL_MS,
} from './ports';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

interface SseTransport {
	response: Response;
	end(): void;
}

function sseTransport(): SseTransport {
	let controller!: ReadableStreamDefaultController<Uint8Array>;
	const stream = new ReadableStream<Uint8Array>({
		start(c) {
			controller = c;
		},
	});
	return {
		response: new Response(stream, {
			headers: { 'Content-Type': 'text/event-stream' },
		}),
		end() {
			controller.close();
		},
	};
}

function intervalFor(agentId: string): number {
	const options = listeningPortsQueryOptions(agentId);
	return (options.refetchInterval as () => number)();
}

afterEach(() => {
	releaseListeningPorts('agent-query-test');
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

describe('listening-port query follow', () => {
	it('uses a slow safety poll only while live and closes after the last ref', async () => {
		vi.useFakeTimers();
		const transport = sseTransport();
		const fetchMock = vi.fn<Fetch>(async () => transport.response);
		vi.stubGlobal('fetch', fetchMock);
		const queryClient = new QueryClient();
		const agentId = 'agent-query-test';

		expect(intervalFor(agentId)).toBe(PORTS_FALLBACK_POLL_MS);
		followListeningPorts(agentId, queryClient);
		followListeningPorts(agentId, queryClient);
		await vi.advanceTimersByTimeAsync(0);
		expect(listeningPortsFollowStatus(agentId)).toBe('live');
		expect(intervalFor(agentId)).toBe(PORTS_LIVE_SAFETY_POLL_MS);
		expect(fetchMock).toHaveBeenCalledTimes(1);

		releaseListeningPorts(agentId);
		expect(listeningPortsFollowStatus(agentId)).toBe('live');
		releaseListeningPorts(agentId);
		expect(listeningPortsFollowStatus(agentId)).toBe('idle');
		expect(intervalFor(agentId)).toBe(PORTS_FALLBACK_POLL_MS);
		transport.end();
	});

	it('keeps the 15-second fallback when the stream route is unavailable', async () => {
		vi.useFakeTimers();
		const fetchMock = vi.fn<Fetch>(
			async () =>
				new Response(JSON.stringify({ message: 'Not found.' }), {
					status: 404,
					headers: { 'Content-Type': 'application/json' },
				})
		);
		vi.stubGlobal('fetch', fetchMock);
		const agentId = 'agent-query-test';
		followListeningPorts(agentId, new QueryClient());
		await vi.advanceTimersByTimeAsync(0);
		expect(listeningPortsFollowStatus(agentId)).toBe('polling');
		expect(intervalFor(agentId)).toBe(PORTS_FALLBACK_POLL_MS);
	});
});

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

describe('port-share query and mutation wiring', () => {
	const share = {
		workspaceId: 'ws-1',
		agentName: 'main',
		port: 5500,
		shareLevel: 'authenticated' as const,
		protocol: 'http',
	};

	it('keys the list per workspace and stays disabled without an id', () => {
		expect(portSharesKeys.workspace('ws-1')).toEqual(['port-shares', 'workspace', 'ws-1']);
		const disabled = portSharesQueryOptions(undefined);
		expect(disabled.enabled).toBe(false);
		expect(portSharesQueryOptions('ws-1').queryKey).toEqual(portSharesKeys.workspace('ws-1'));
	});

	it('upsert posts through the API and invalidates the workspace list', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(share, 201));
		vi.stubGlobal('fetch', fetchMock);
		const queryClient = new QueryClient();
		const invalidate = vi.spyOn(queryClient, 'invalidateQueries');
		const options = upsertPortShareMutationOptions('ws-1', queryClient);

		const created = await options.mutationFn({
			agent_name: 'main',
			port: 5500,
			share_level: 'authenticated',
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/workspaces/ws-1/port-shares');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('POST');
		expect(created.shareLevel).toBe('authenticated');

		await options.onSuccess?.(created, { agent_name: 'main', port: 5500, share_level: 'authenticated' }, undefined);
		expect(invalidate).toHaveBeenCalledWith({
			queryKey: portSharesKeys.workspace('ws-1'),
		});
	});

	it('revoke deletes the exact coordinate and invalidates the workspace list', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(share));
		vi.stubGlobal('fetch', fetchMock);
		const queryClient = new QueryClient();
		const invalidate = vi.spyOn(queryClient, 'invalidateQueries');
		const options = deletePortShareMutationOptions('ws-1', queryClient);

		const revoked = await options.mutationFn({ agentName: 'main', port: 5500 });
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/workspaces/ws-1/port-shares/main/5500'
		);
		expect(fetchMock.mock.calls[0][1]?.method).toBe('DELETE');
		expect(revoked.port).toBe(5500);

		await options.onSettled?.(revoked, null, { agentName: 'main', port: 5500 }, undefined);
		expect(invalidate).toHaveBeenCalledWith({
			queryKey: portSharesKeys.workspace('ws-1'),
		});
	});

	it('invalidates the list after a failed revoke too (racing 404 settles drift)', async () => {
		const queryClient = new QueryClient();
		const invalidate = vi.spyOn(queryClient, 'invalidateQueries');
		const options = deletePortShareMutationOptions('ws-1', queryClient);
		const gone = new Error('Resource not found or you do not have access to this resource');

		// The revoke itself failed (e.g. the share was already revoked by a
		// racing caller); onSettled still invalidates so the drifted list
		// refetches instead of showing a stale row forever.
		await options.onSettled?.(undefined, gone, { agentName: 'main', port: 5501 }, undefined);
		expect(invalidate).toHaveBeenCalledWith({
			queryKey: portSharesKeys.workspace('ws-1'),
		});
	});

	it('refuses to call the network when the workspace id is missing', () => {
		const queryClient = new QueryClient();
		const upsert = upsertPortShareMutationOptions(undefined, queryClient);
		expect(() =>
			upsert.mutationFn({ agent_name: 'main', port: 5500, share_level: 'public' })
		).toThrow('Missing workspace id');
		const revoke = deletePortShareMutationOptions(undefined, queryClient);
		expect(() => revoke.mutationFn({ agentName: 'main', port: 5500 })).toThrow(
			'Missing workspace id'
		);
	});
});
