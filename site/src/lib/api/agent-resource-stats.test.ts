import { afterEach, describe, expect, it, vi } from 'vitest';
import { fetchAgentResourceStats } from './agent-resource-stats';
import { ApiError } from './client';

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

describe('fetchAgentResourceStats', () => {
	it('requests the agent-detail route and returns the projected stats', async () => {
		const stats = {
			current: {
				cpu_percent: 12.5,
				memory_bytes: 1073741824,
				collected_at: '2026-01-01T00:01:00Z',
				age_seconds: 7,
			},
			recent: [
				{
					collected_at: '2026-01-01T00:01:00Z',
					cpu_percent: 12.5,
					memory_bytes: 1073741824,
				},
				{
					collected_at: '2026-01-01T00:00:00Z',
					cpu_percent: 30,
					memory_bytes: 1082130432,
				},
			],
			retention_secs: 86400,
		};
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ id: 'agent-1', name: 'dev', resource_stats: stats })
		);
		vi.stubGlobal('fetch', fetchMock);

		const result = await fetchAgentResourceStats('agent-1');
		expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/agents/agent-1');
		expect(result).toEqual(stats);
		expect(result?.recent[0]?.cpu_percent).toBe(12.5);
	});

	it('distinguishes server-side no-samples (current null) from a missing projection', async () => {
		const noSamples = vi.fn<Fetch>(async () =>
			jsonResponse({ resource_stats: { current: null, recent: [], retention_secs: 86400 } })
		);
		vi.stubGlobal('fetch', noSamples);
		const result = await fetchAgentResourceStats('agent-1');
		expect(result).not.toBeNull();
		expect(result?.current).toBeNull();
		expect(result?.recent).toEqual([]);

		const oldServer = vi.fn<Fetch>(async () => jsonResponse({ id: 'agent-1' }));
		vi.stubGlobal('fetch', oldServer);
		expect(await fetchAgentResourceStats('agent-1')).toBeNull();
	});

	it('surfaces RBAC refusals as ApiError, never as empty stats', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse(
				{
					message: 'Resource not found or you do not have access to this resource',
					code: 'NOT_FOUND',
					request_id: 'req-1',
				},
				404
			)
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(fetchAgentResourceStats('gone')).rejects.toBeInstanceOf(ApiError);
	});

	it('encodes reserved agent id characters', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({}));
		vi.stubGlobal('fetch', fetchMock);
		await fetchAgentResourceStats('agent/1');
		expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/agents/agent%2F1');
	});
});
