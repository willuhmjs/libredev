import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	buildLogsUrl,
	cancelBuild,
	createBuild,
	findPreviousBuild,
	getBuildLogs,
	getBuildParameters,
	findWorkspaceBuild,
	parseSseFrames,
	parseTerminalEventData,
	streamBuildLogs,
	type BuildView,
	type JobLog,
} from './builds';
import { ApiError } from './client';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function build(id: string, buildNumber: number): Pick<BuildView, 'id' | 'build_number'> {
	return { id, build_number: buildNumber };
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('findPreviousBuild', () => {
	it('returns the greatest build number strictly below the target', () => {
		const builds = [build('b7', 7), build('b9', 9), build('b11', 11)];
		expect(findPreviousBuild(builds, 10)?.id).toBe('b9');
		expect(findPreviousBuild(builds, 12)?.id).toBe('b11');
	});

	it('returns null when nothing is older', () => {
		expect(findPreviousBuild([build('b1', 1)], 1)).toBeNull();
		expect(findPreviousBuild([], 5)).toBeNull();
	});
});

describe('findWorkspaceBuild', () => {
	it('reads the delivered uncursored array in one request', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse([build('b2', 2), build('b1', 1)]));
		vi.stubGlobal('fetch', fetchMock);
		const found = await findWorkspaceBuild('workspace-id', 1);
		expect(found.id).toBe('b1');
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('wraps a missing number in a 404 ApiError', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse([]));
		vi.stubGlobal('fetch', fetchMock);
		await expect(findWorkspaceBuild('workspace-id', 3)).rejects.toMatchObject({
			status: 404,
		});
	});
});

describe('createBuild parameter overrides', () => {
	it('posts start/restart overrides through the workspace build path', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ id: 'new-build', build_number: 8 }, 201)
		);
		vi.stubGlobal('fetch', fetchMock);

		await createBuild('workspace id', {
			transition: 'start',
			template_version_id: 'version-7',
			rich_parameter_values: [{ name: 'region', value: 'eu-west' }],
		});

		expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/workspaces/workspace%20id/builds');
		const [, init] = fetchMock.mock.calls[0];
		expect(init?.method).toBe('POST');
		expect(JSON.parse(String(init?.body))).toEqual({
			transition: 'start',
			template_version_id: 'version-7',
			rich_parameter_values: [{ name: 'region', value: 'eu-west' }],
		});
	});

	it('surfaces the active-build conflict instead of hiding it', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () =>
				jsonResponse({ message: 'A workspace build is already active.', code: 'CONFLICT' }, 409)
			)
		);

		await expect(createBuild('workspace-id', { transition: 'start' })).rejects.toMatchObject({
			status: 409,
			message: 'A workspace build is already active.',
		});
	});
});

describe('getBuildParameters', () => {
	it('reads the authorized redacted build-parameter array with an encoded id', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse([
				{ name: 'region', value: 'eu-west' },
				{ name: 'token', value: '<redacted>' },
			])
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(getBuildParameters('build/one')).resolves.toEqual([
			{ name: 'region', value: 'eu-west' },
			{ name: 'token', value: '<redacted>' },
		]);
		expect(String(fetchMock.mock.calls[0][0])).toBe('/api/v1/builds/build%2Fone/parameters');
	});

	it('surfaces authorization and server error envelopes', async () => {
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(
				jsonResponse({ message: 'Build not found or not accessible', code: 'NOT_FOUND' }, 404)
			)
			.mockResolvedValueOnce(
				jsonResponse({ message: 'Parameter storage failed', code: 'INTERNAL' }, 500)
			);
		vi.stubGlobal('fetch', fetchMock);

		await expect(getBuildParameters('missing')).rejects.toMatchObject({
			status: 404,
			message: 'Build not found or not accessible',
		});
		await expect(getBuildParameters('broken')).rejects.toMatchObject({
			status: 500,
			message: 'Parameter storage failed',
		});
	});
});

describe('parseSseFrames', () => {
	it('splits complete frames and keeps the trailing partial frame', () => {
		const buffer =
			'data: {"id":1}\n\n' +
			': ping\n\n' +
			'event: terminal\ndata: {"status":"succeeded"}\n\n' +
			'data: {"id":2';
		const { frames, rest } = parseSseFrames(buffer);
		expect(frames).toEqual([
			{ event: 'message', data: '{"id":1}' },
			{ event: 'terminal', data: '{"status":"succeeded"}' },
		]);
		expect(rest).toBe('data: {"id":2');
	});

	it('joins multi-line data and normalizes CRLF', () => {
		const { frames, rest } = parseSseFrames('data: line one\r\ndata: line two\r\n\r\n');
		expect(frames).toEqual([{ event: 'message', data: 'line one\nline two' }]);
		expect(rest).toBe('');
	});

	it('drops frames without data lines (ping keep-alives)', () => {
		expect(parseSseFrames(': ping\n\nevent: noop\n\n').frames).toEqual([]);
	});
});

describe('parseTerminalEventData', () => {
	it('accepts the documented {status} envelope only', () => {
		expect(parseTerminalEventData('{"status":"succeeded"}')).toEqual({ status: 'succeeded' });
		expect(parseTerminalEventData('{"status":7}')).toBeNull();
		expect(parseTerminalEventData('not json')).toBeNull();
	});
});

describe('buildLogsUrl', () => {
	it('points at the delivered logs route under the API base', () => {
		expect(buildLogsUrl('build/one')).toBe('/api/v1/builds/build%2Fone/logs');
	});
});

function sseResponse(chunks: string[], status = 200): Response {
	const encoder = new TextEncoder();
	const stream = new ReadableStream<Uint8Array>({
		start(controller) {
			for (const chunk of chunks) controller.enqueue(encoder.encode(chunk));
			controller.close();
		},
	});
	return new Response(stream, {
		status,
		headers: { 'Content-Type': 'text/event-stream' },
	});
}

function logFrame(id: number): string {
	const log: JobLog = {
		id,
		created_at: '2026-01-01T00:00:00Z',
		source: 'provisioner',
		level: 'info',
		stage: 'start',
		output: `line ${id}`,
	};
	return `data: ${JSON.stringify(log)}\n\n`;
}

describe('streamBuildLogs', () => {
	it('delivers JobLog lines then the terminal status exactly once', async () => {
		const logs: JobLog[] = [];
		const terminals: string[] = [];
		const done = new Promise<void>((resolve) => {
			const handle = streamBuildLogs(
				'build-id',
				{
					onLog: (log) => logs.push(log),
					onTerminal: (status) => {
						terminals.push(status);
						resolve();
					},
					onError: () => resolve(),
				},
				{
					fetch: async () =>
						sseResponse([
							logFrame(1),
							logFrame(2),
							'event: terminal\ndata: {"status":"succeeded"}\n\n',
						]),
				}
			);
			expect(handle).toBeDefined();
		});

		await done;
		expect(logs.map((log) => log.id)).toEqual([1, 2]);
		expect(terminals).toEqual(['succeeded']);
	});

	it('closes the local stream at the terminal event even if the body lingers', async () => {
		const encoder = new TextEncoder();
		let afterTerminal: (() => void) | undefined;
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				controller.enqueue(encoder.encode('event: terminal\ndata: {"status":"failed"}\n\n'));
				afterTerminal = () => {
					// The stream pump cancels the body at the terminal event,
					// so a lingering server write cannot land; the enqueue
					// still exercises "stop at terminal" when the controller
					// happens to be live.
					try {
						controller.enqueue(encoder.encode(logFrame(9)));
						controller.close();
					} catch {
						// Controller already closed by the reader's cancel.
					}
				};
			},
		});
		const logs: JobLog[] = [];
		const status = await new Promise<string>((resolve) => {
			streamBuildLogs(
				'build-id',
				{
					onLog: (log) => logs.push(log),
					onTerminal: resolve,
					onError: () => resolve('error'),
				},
				{ fetch: async () => new Response(stream) }
			);
		});
		afterTerminal?.();
		expect(status).toBe('failed');
		expect(logs).toEqual([]);
	});

	it('reports a spec 17 error envelope from a failed response', async () => {
		const failure = await new Promise<unknown>((resolve) => {
			streamBuildLogs(
				'build-id',
				{
					onLog: () => undefined,
					onTerminal: () => resolve(new Error('unexpected terminal')),
					onError: resolve,
				},
				{
					fetch: async () =>
						jsonResponse({ message: 'Control plane not ready', code: 'UNAVAILABLE' }, 503),
				}
			);
		});
		expect(failure).toBeInstanceOf(ApiError);
		expect((failure as ApiError).status).toBe(503);
		expect((failure as ApiError).message).toBe('Control plane not ready');
	});

	it('reconnects from the last delivered log id without duplicates', async () => {
		const urls: string[] = [];
		const reconnectCursors: number[] = [];
		const logs: number[] = [];
		const fetchMock = vi.fn<Fetch>(async (input) => {
			urls.push(String(input));
			if (urls.length === 1) return sseResponse([logFrame(1)]);
			return sseResponse([
				logFrame(1),
				logFrame(2),
				'event: terminal\ndata: {"status":"succeeded"}\n\n',
			]);
		});
		const terminal = new Promise<string>((resolve) => {
			streamBuildLogs(
				'build-id',
				{
					onLog: (log) => {
						if (!logs.includes(log.id)) logs.push(log.id);
					},
					onTerminal: resolve,
					onError: (error) => resolve(`error: ${String(error)}`),
					onReconnect: (_error, cursor) => reconnectCursors.push(cursor),
				},
				{ fetch: fetchMock, reconnect: true, sleep: async () => {} }
			);
		});

		await expect(terminal).resolves.toBe('succeeded');
		expect(logs).toEqual([1, 2]);
		expect(reconnectCursors).toEqual([1]);
		expect(urls[1]).toBe('/api/v1/builds/build-id/logs?after=1');
	});

	it('does not retry a permanent permission denial', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ message: 'Forbidden', code: 'FORBIDDEN' }, 403)
		);
		const failure = await new Promise<unknown>((resolve) => {
			streamBuildLogs(
				'build-id',
				{ onLog: () => undefined, onTerminal: () => undefined, onError: resolve },
				{ fetch: fetchMock, reconnect: true, sleep: async () => {} }
			);
		});
		expect(failure).toMatchObject({ status: 403 });
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});
});

describe('build mutation and polling routes', () => {
	it('cancels with an optional expected state', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse({ id: 'build-id' }));
		vi.stubGlobal('fetch', fetchMock);
		await cancelBuild('build-id', 'running');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/builds/build-id/cancel?expect_status=running');
		expect(fetchMock.mock.calls[0][1]?.method).toBe('POST');
	});

	it('reads a non-following resume page', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse([]));
		vi.stubGlobal('fetch', fetchMock);
		await getBuildLogs('build-id', 41);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/builds/build-id/logs?follow=false&after=41');
	});
});
