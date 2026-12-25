import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	COORDINATOR_DEBUG_PATH,
	coordinatorEndpointLabel,
	getCoordinatorDebugSnapshot,
} from './coordinator';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

// Keep identical to ENDPOINT_REDACTION_FIXTURES in
// crates/libredev-mesh/src/coordinator.rs. These common ASCII cases avoid the
// browser's intentional case/default-port normalization differences.
const ENDPOINT_REDACTION_FIXTURES = [
	['  host.example:51820  ', 'host.example:51820'],
	['host.example:51820?token=CANARY_QUERY', 'host.example:51820'],
	[
		'user:CANARY_PASSWORD@host.example:51820#CANARY_FRAGMENT',
		'host.example:51820',
	],
	[
		'https://user:CANARY_USERINFO@mesh.example:8443/CANARY_PATH?token=CANARY_QUERY#CANARY_FRAGMENT',
		'https://mesh.example:8443',
	],
	[
		'wss://relay.example/CANARY_PATH?token=CANARY_QUERY#CANARY_FRAGMENT',
		'wss://relay.example',
	],
	[
		'mesh+v1.2-test://relay.example:8443/CANARY_PATH?token=CANARY_QUERY',
		'mesh+v1.2-test://relay.example:8443',
	],
	['canary-token://mesh.example/private?token=CANARY_QUERY', '[redacted]'],
	['CaNaRy-ToKeN://mesh.example/CANARY_PATH', '[redacted]'],
	['canary-SeCrEt://mesh.example', '[redacted]'],
	['CANARY-NONCE+v1://mesh.example', '[redacted]'],
	['canary-credential://mesh.example', '[redacted]'],
	['canary-password://mesh.example', '[redacted]'],
	['canary-passwd://mesh.example', '[redacted]'],
	['canary-private-key://mesh.example', '[redacted]'],
	['canary-api-key://mesh.example', '[redacted]'],
	['canary-key://mesh.example', '[redacted]'],
	['canary-authorization://mesh.example', '[redacted]'],
	['canary-cookie://mesh.example', '[redacted]'],
	['https://mesh.token.example:8443/CANARY_PATH', '[redacted]'],
	['https://MESH.SECRET.EXAMPLE:8443', '[redacted]'],
	['CANARY_SESSION_NONCE', '[redacted]'],
	['CANARY_CREDENTIAL:123', '[redacted]'],
	['CANARY_KEY:123', '[redacted]'],
	['[CANARY:TOKEN]:123', '[redacted]'],
	['[fd7a::1%eth0]:123', '[redacted]'],
	['host.example:not-a-port', '[redacted]'],
	['host.example:70000', '[redacted]'],
	['https://user:pass@/CANARY_PATH', '[redacted]'],
	['', '[redacted]'],
] as const;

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

	it('matches the shared server/browser endpoint redaction fixtures', () => {
		for (const [index, [raw, expected]] of ENDPOINT_REDACTION_FIXTURES.entries()) {
			const label = coordinatorEndpointLabel(raw);
			// Assert booleans rather than labels so a regression cannot print
			// canary material through the test runner's failure diff.
			expect({
				index,
				matchesExpected: label === expected,
				canaryFree: !label.toLowerCase().includes('canary'),
			}).toEqual({ index, matchesExpected: true, canaryFree: true });
		}
	});

	it('documents WHATWG case and default-port normalization after scheme validation', () => {
		const label = coordinatorEndpointLabel(
			'HTTPS://MESH.EXAMPLE:443/CANARY_PATH?token=CANARY_QUERY#CANARY_FRAGMENT'
		);
		expect({
			matchesExpected: label === 'https://mesh.example',
			canaryFree: !label.toLowerCase().includes('canary'),
		}).toEqual({ matchesExpected: true, canaryFree: true });
	});
});
