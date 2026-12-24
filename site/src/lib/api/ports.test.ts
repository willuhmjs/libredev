import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	deletePortShare,
	findPortShare,
	getListeningPorts,
	listPortShares,
	parseListeningPortsWatchReport,
	portShareKey,
	upsertPortShare,
	watchListeningPorts,
	type ListeningPortsReport,
	type PortShare,
	type PortShareInput,
} from './ports';
import type { StreamHandle } from './stream';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

interface SseTransport {
	response: Response;
	push(text: string): void;
	end(): void;
}

function sseTransport(): SseTransport {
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
		push(text) {
			controller.enqueue(encoder.encode(text));
		},
		end() {
			controller.close();
		},
	};
}

const handles: StreamHandle[] = [];
function tracked(handle: StreamHandle): StreamHandle {
	handles.push(handle);
	return handle;
}

afterEach(() => {
	for (const handle of handles.splice(0)) handle.close();
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

describe('listening-ports contract', () => {
	it('reads the agent route with the exact path', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				agent_id: 'agent-1',
				protocol: 'tcp',
				ports: [22, 8080],
				collected_at: '2026-01-01T00:00:00Z',
				stale: false,
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(getListeningPorts('agent-1')).resolves.toMatchObject({
			protocol: 'tcp',
			ports: [22, 8080],
			collected_at: '2026-01-01T00:00:00Z',
			stale: false,
		});
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/agents/agent-1/listening-ports');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('GET');
	});

	it('encodes agent ids containing reserved characters', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({}));
		vi.stubGlobal('fetch', fetchMock);
		await getListeningPorts('a/b c');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/agents/a%2Fb%20c/listening-ports');
	});

	it('keeps never-reported honest: no ports, no timestamp, not stale', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({
				agent_id: 'agent-1',
				protocol: 'tcp',
				ports: [],
				collected_at: null,
				stale: false,
			})
		);
		vi.stubGlobal('fetch', fetchMock);

		const report = await getListeningPorts('agent-1');
		expect(report.ports).toEqual([]);
		expect(report.collected_at).toBeNull();
		expect(report.stale).toBe(false);
	});

	it('surfaces stale snapshots and API errors without masking them', async () => {
		const staleFetch = vi.fn<Fetch>(async () =>
			jsonResponse({
				agent_id: 'agent-1',
				protocol: 'tcp',
				ports: [8080],
				collected_at: '2020-01-01T00:00:00Z',
				stale: true,
			})
		);
		vi.stubGlobal('fetch', staleFetch);
		await expect(getListeningPorts('agent-1')).resolves.toMatchObject({ stale: true });

		const { ApiError } = await import('./client');
		const denial = vi.fn<Fetch>(async () =>
			jsonResponse({ message: 'nope', code: 'FORBIDDEN' }, 403)
		);
		vi.stubGlobal('fetch', denial);
		await expect(getListeningPorts('agent-1')).rejects.toBeInstanceOf(ApiError);
	});
});

describe('listening-ports watch', () => {
	function report(overrides: Partial<ListeningPortsReport> = {}): ListeningPortsReport {
		return {
			agent_id: 'agent-1',
			protocol: 'tcp',
			ports: [8080],
			collected_at: '2026-01-01T00:00:00Z',
			stale: false,
			...overrides,
		};
	}

	it('reconnects with Last-Event-ID and replays full fresh and stale snapshots', async () => {
		vi.useFakeTimers();
		const first = sseTransport();
		const second = sseTransport();
		const fetchMock = vi
			.fn<Fetch>(async () => first.response)
			.mockResolvedValueOnce(first.response)
			.mockResolvedValue(second.response);
		const reports: ListeningPortsReport[] = [];
		const statuses: string[] = [];
		tracked(
			watchListeningPorts(
				'agent-1',
				{
					onReport: (report) => reports.push(report),
					onStatus: (status) => statuses.push(status),
				},
				{ fetch: fetchMock }
			)
		);
		await vi.advanceTimersByTimeAsync(0);
		first.push(
			`id: 2026-01-01T00:00:00.000000000Z\nevent: listening-ports\ndata: ${JSON.stringify(report())}\n\n`
		);
		await vi.advanceTimersByTimeAsync(0);
		expect(reports).toEqual([report()]);

		first.end();
		await vi.advanceTimersByTimeAsync(499);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		await vi.advanceTimersByTimeAsync(1);
		await vi.advanceTimersByTimeAsync(0);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		const resumeHeaders = new Headers(
			(fetchMock.mock.calls[1]?.[1] as RequestInit | undefined)?.headers
		);
		expect(resumeHeaders.get('Last-Event-ID')).toBe('2026-01-01T00:00:00.000000000Z');

		const stale = report({ ports: [], stale: true });
		second.push(
			`id: 2026-01-01T00:01:00.000000000Z\nevent: listening-ports\ndata: ${JSON.stringify(stale)}\n\n`
		);
		await vi.advanceTimersByTimeAsync(0);
		expect(reports).toEqual([report(), stale]);
		expect(statuses).toContain('live');
		expect(statuses).toContain('reconnecting');
	});

	it('falls back to polling when the watch route is not mounted', async () => {
		vi.useFakeTimers();
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ message: 'Not found.', code: 'NOT_FOUND' }, 404)
		);
		const statuses: string[] = [];
		tracked(
			watchListeningPorts(
				'agent-1',
				{ onReport: vi.fn(), onStatus: (status) => statuses.push(status) },
				{
					fetch: fetchMock,
				}
			)
		);
		await vi.advanceTimersByTimeAsync(0);
		expect(statuses.at(-1)).toBe('polling');
		await vi.advanceTimersByTimeAsync(120_000);
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('rejects cross-agent, malformed, and non-TCP frames without inventing ports', () => {
		expect(parseListeningPortsWatchReport(JSON.stringify(report()), 'agent-1')).toEqual(report());
		expect(
			parseListeningPortsWatchReport(JSON.stringify(report({ agent_id: 'agent-2' })), 'agent-1')
		).toBeNull();
		expect(parseListeningPortsWatchReport('not json', 'agent-1')).toBeNull();
		expect(
			parseListeningPortsWatchReport(
				JSON.stringify(report({ protocol: 'udp' as 'tcp' })),
				'agent-1'
			)
		).toBeNull();
		expect(
			parseListeningPortsWatchReport(JSON.stringify(report({ ports: [0, 8080] })), 'agent-1')
		).toBeNull();
	});
});

/**
 * The pinned port-share creation answer (`store::PortShareView` camelCase,
 * mirrored by `crates/libredev-server/tests/apps_crud_pg.rs`). If a future
 * contract migration renames these keys server-side, the server test fails
 * in the same atomic change that must migrate this literal.
 */
function pinnedShare(): PortShare {
	return {
		workspaceId: 'ws-1',
		agentName: 'main',
		port: 5500,
		shareLevel: 'authenticated',
		protocol: 'http',
	};
}

describe('port-share routes', () => {
	it('lists through the exact GET route and decodes camelCase rows', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse([pinnedShare()]));
		await expect(listPortShares('ws 1', fetchMock)).resolves.toEqual([
			expect.objectContaining({ shareLevel: 'authenticated', protocol: 'http' }),
		]);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/workspaces/ws%201/port-shares');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('GET');
	});

	it('creates through POST (never PUT) with the snake_case deny_unknown_fields body', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const input: PortShareInput = {
			agent_name: 'main',
			port: 5500,
			share_level: 'authenticated',
		};
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(pinnedShare(), 201));
		const share = await upsertPortShare('ws-1', input, fetchMock);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/workspaces/ws-1/port-shares');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('POST');
		expect((fetchMock.mock.calls[0][1]?.headers as Headers).get('X-CSRF-Token')).toBe('proof');
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			agent_name: 'main',
			port: 5500,
			share_level: 'authenticated',
		});
		expect(share).toMatchObject({ agentName: 'main', port: 5500 });
	});

	it('replaces an existing share through the same POST with protocol when set', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ ...pinnedShare(), shareLevel: 'public', protocol: 'https' }, 201)
		);
		const share = await upsertPortShare(
			'ws-1',
			{ agent_name: 'main', port: 5500, share_level: 'public', protocol: 'https' },
			fetchMock
		);
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			agent_name: 'main',
			port: 5500,
			share_level: 'public',
			protocol: 'https',
		});
		expect(share.shareLevel).toBe('public');
		expect(share.protocol).toBe('https');
	});

	it('revokes through the exact DELETE route with encoded coordinates', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(pinnedShare()));
		await deletePortShare('ws-1', 'main/dev', 5500, fetchMock);
		expect(fetchMock.mock.calls[0][0]).toBe(
			'/api/v1/workspaces/ws-1/port-shares/main%2Fdev/5500'
		);
		expect(fetchMock.mock.calls[0][1]?.method).toBe('DELETE');
	});

	it('surfaces denials and validation as ApiError without masking the code', async () => {
		const denial = vi.fn<Fetch>(async () =>
			jsonResponse({ message: 'nope', code: 'FORBIDDEN' }, 403)
		);
		await expect(listPortShares('ws-1', denial)).rejects.toMatchObject({
			status: 403,
			code: 'FORBIDDEN',
		});

		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const rejection = vi.fn<Fetch>(async () =>
			jsonResponse(
				{
					message: 'share_level must be one of authenticated, organization, or public.',
					code: 'VALIDATION_FAILED',
					validations: [{ field: 'share_level', detail: 'owner is not delegable' }],
				},
				400
			)
		);
		await expect(
			upsertPortShare(
				'ws-1',
				{ agent_name: 'main', port: 5503, share_level: 'authenticated' },
				rejection
			)
		).rejects.toMatchObject({ status: 400, code: 'VALIDATION_FAILED' });
	});

	it('keys shares by agent/port for panel wiring', () => {
		expect(portShareKey('main', 8080)).toBe('main/8080');
		const shares = [pinnedShare()];
		expect(findPortShare(shares, 'main', 5500)).toBeDefined();
		expect(findPortShare(shares, 'main', 5501)).toBeUndefined();
		expect(findPortShare(undefined, 'main', 5500)).toBeUndefined();
	});
});
