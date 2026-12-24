import { afterEach, describe, expect, it, vi } from 'vitest';

import {
	accessUrlProbeSummary,
	getHealthReport,
	getHealthSettings,
	updateHealthSettings,
	websocketProbeSummary,
	type HealthSettings,
} from './health';
import type { HealthSectionReport } from './types.gen';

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

describe('health settings API contract', () => {
	it('reads the mute list from the mounted debug health-settings route', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ dismissed_sections: [] }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(getHealthSettings()).resolves.toEqual({ dismissed_sections: [] });
		expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/debug/health/settings');
		expect(fetchMock.mock.calls[0][1]?.method ?? 'GET').toBe('GET');
	});

	it('replaces the whole mute list through a CSRF-guarded PUT', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ dismissed_sections: ['database', 'realtime'] })
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(
			updateHealthSettings({ dismissed_sections: ['database', 'realtime'] })
		).resolves.toEqual({ dismissed_sections: ['database', 'realtime'] });

		const [url, init] = fetchMock.mock.calls[0];
		expect(String(url)).toBe('/api/v1/debug/health/settings');
		expect(init?.method).toBe('PUT');
		// The full list rides every write: the server replaces, never merges,
		// so unmuting is expressible as omission without a second verb.
		expect(JSON.parse(String(init?.body))).toEqual({
			dismissed_sections: ['database', 'realtime'],
		});
		// The double-submit proof rides the state-changing verb.
		expect((init?.headers as Headers).get('X-CSRF-Token')).toBe('proof');
	});

	it('unmuting everything is an empty-list replace', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ dismissed_sections: [] }));
		vi.stubGlobal('fetch', fetchMock);

		await expect(updateHealthSettings({ dismissed_sections: [] })).resolves.toEqual({
			dismissed_sections: [],
		});
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			dismissed_sections: [],
		});
	});

	it('surfaces the server denial instead of assuming the mute landed', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse(
				{ message: 'Insufficient permissions.', code: 'FORBIDDEN', request_id: 'req-1' },
				403
			)
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(updateHealthSettings({ dismissed_sections: ['database'] })).rejects.toMatchObject({
			status: 403,
			code: 'FORBIDDEN',
			requestId: 'req-1',
		});
	});

	it('surfaces the validation envelope for unknown sections', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse(
				{
					message: 'dismissed_sections contains an unknown health section.',
					code: 'VALIDATION_FAILED',
				},
				400
			)
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(
			// Vocabulary newer than this build decodes to the server's
			// `unknown` fallback and is refused with 400.
			updateHealthSettings({
				dismissed_sections: ['somewhere_new' as HealthSettings['dismissed_sections'][number]],
			})
		).rejects.toMatchObject({ status: 400, code: 'VALIDATION_FAILED' });
	});
});

/** Wire sections as the server flattens them: probe detail keys ride the
 *  section object itself (see `into_wire` on the Rust side). */
function wireSection(section: string, rest: Record<string, unknown>): HealthSectionReport {
	return {
		section,
		severity: 'ok',
		dismissed: false,
		warnings: [],
		error: null,
		...rest,
	} as unknown as HealthSectionReport;
}

describe('health report access probes', () => {
	it('forces a fresh report through the query-string verb', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ sections: [] }));
		vi.stubGlobal('fetch', fetchMock);

		await getHealthReport(true);
		expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/health?force=true');

		await getHealthReport();
		expect(String(fetchMock.mock.calls[1][0])).toBe('/api/v1/health');
		expect(fetchMock.mock.calls[1][1]?.method ?? 'GET').toBe('GET');
	});

	it('summarizes a passing websocket echo round', () => {
		const summary = websocketProbeSummary(
			wireSection('websocket', {
				reachable: true,
				upgraded: true,
				rounds_planned: 3,
				rounds_completed: 3,
				round_rtt_ms: [1, 2, 3],
				max_message_bytes: 65536,
			})
		);
		expect(summary).toEqual({
			reachable: true,
			upgraded: true,
			roundsCompleted: 3,
			roundsPlanned: 3,
			roundRttMs: [1, 2, 3],
			failure: null,
		});
	});

	it('extracts the stable failure code from a failing echo probe', () => {
		const summary = websocketProbeSummary(
			wireSection('websocket', {
				severity: 'error',
				reachable: true,
				upgraded: true,
				rounds_planned: 3,
				rounds_completed: 0,
				round_rtt_ms: [],
				failure: {
					code: 'LWS03',
					stage: 'round 0',
					round: 0,
					status: null,
					detail: 'expected text echo, got text with different content',
				},
			})
		);
		expect(summary?.failure).toMatchObject({ code: 'LWS03', stage: 'round 0', round: 0 });
		expect(summary?.roundsCompleted).toBe(0);
	});

	it('summarizes the access-URL /healthz dial', () => {
		const ok = accessUrlProbeSummary(
			wireSection('access_url', {
				reachable: true,
				status: 200,
				latency_ms: 4,
				body_bytes: 2,
				body_truncated: false,
			})
		);
		expect(ok).toEqual({
			reachable: true,
			status: 200,
			latencyMs: 4,
			bodyBytes: 2,
			bodyTruncated: false,
			failure: null,
		});

		const refused = accessUrlProbeSummary(
			wireSection('access_url', {
				severity: 'error',
				reachable: true,
				status: 503,
				failure: { code: 'LAU03', stage: 'status', round: null, status: 503, detail: null },
			})
		);
		expect(refused?.failure?.code).toBe('LAU03');
		expect(refused?.latencyMs).toBeNull();
	});

	it('stays silent for sections without probe payloads', () => {
		const database = wireSection('database', { reachable: false });
		expect(websocketProbeSummary(database)).toBeUndefined();
		expect(accessUrlProbeSummary(database)).toBeUndefined();
		// A websocket section predating the probe payloads renders nothing.
		expect(websocketProbeSummary(wireSection('websocket', {}))).toBeUndefined();
		expect(accessUrlProbeSummary(wireSection('access_url', {}))).toBeUndefined();
	});
});
