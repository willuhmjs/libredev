import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	COORDINATOR_DEBUG_PATH,
	coordinatorEndpointLabel,
	getCoordinatorDebugSnapshot,
} from './coordinator';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('coordinator debug API', () => {
	it('reads the fixed debug route with GET and manually typed wire data', async () => {
		const payload = {
			nodes: [{ node_id: 'node-1', status: 'live', endpoints: ['127.0.0.1:51820'] }],
			tunnels: [],
		};
		const fetchMock = vi.fn<Fetch>(async () =>
			new Response(JSON.stringify(payload), {
				status: 200,
				headers: { 'Content-Type': 'application/json' },
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(getCoordinatorDebugSnapshot()).resolves.toEqual(payload);
		expect(COORDINATOR_DEBUG_PATH).toBe('/debug/coordinator');
		expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/debug/coordinator');
		expect(fetchMock.mock.calls[0][1]?.method ?? 'GET').toBe('GET');
	});

	it('defensively removes endpoint credentials, paths, queries, and ambiguous nonces', () => {
		for (const [raw, expected] of [
			[
				'https://user:CANARY_USERINFO@mesh.example:443/CANARY_PATH?token=CANARY_QUERY#CANARY_FRAGMENT',
				'https://mesh.example:443',
			],
			['host.example:51820?token=CANARY_QUERY', 'host.example:51820'],
			['user:CANARY_PASSWORD@host.example:51820', 'host.example:51820'],
			['CANARY_SESSION_NONCE', '[redacted]'],
			['CANARY_CREDENTIAL:123', '[redacted]'],
			['CANARY_KEY:123', '[redacted]'],
			['[CANARY:TOKEN]:123', '[redacted]'],
			['[fd7a::1%eth0]:123', '[redacted]'],
			['host.example:not-a-port', '[redacted]'],
		] as const) {
			const label = coordinatorEndpointLabel(raw);
			expect(label).toBe(expected);
			expect(label).not.toContain('CANARY');
		}
	});
});
