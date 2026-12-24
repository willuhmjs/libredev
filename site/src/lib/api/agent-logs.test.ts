import { afterEach, describe, expect, it, vi } from 'vitest';
import { fetchAgentStartupLogs } from './agent-logs';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('fetchAgentStartupLogs', () => {
	it('requests the canonical startup-logs path and returns the array', async () => {
		const rows = [
			{
				id: 7,
				created_at: '2026-01-01T00:00:00Z',
				output: 'export GH_TOKEN=***',
				level: 'warn',
				source_id: 'source-id',
			},
		];
		const fetchMock = vi.fn<Fetch>(
			async () =>
				new Response(JSON.stringify(rows), {
					status: 200,
					headers: { 'Content-Type': 'application/json' },
				})
		);
		vi.stubGlobal('fetch', fetchMock);

		const logs = await fetchAgentStartupLogs('agent-1');
		expect(logs).toEqual(rows);
		expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/agents/agent-1/startup-logs');
	});

	it('encodes after and limit cursors', async () => {
		const fetchMock = vi.fn<Fetch>(
			async () =>
				new Response('[]', { status: 200, headers: { 'Content-Type': 'application/json' } })
		);
		vi.stubGlobal('fetch', fetchMock);

		await fetchAgentStartupLogs('agent-2', { after: 41, limit: 200 });
		expect(fetchMock.mock.calls[0]?.[0]).toBe(
			'/api/v1/agents/agent-2/startup-logs?after=41&limit=200'
		);
	});
});
