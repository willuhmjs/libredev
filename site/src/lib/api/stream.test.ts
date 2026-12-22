import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	backoffDelayMs,
	cursorStorageKey,
	IDLE_TIMEOUT_MS,
	openEventStream,
	openResilientSocket,
	parseResyncHint,
	parseStreamFrames,
	retryAfterMs,
	subscribeRealtime,
	type StreamFrame,
	type StreamHandle,
} from './stream';

interface SseTransport {
	response: Response;
	push(text: string): void;
	end(): void;
}

function sseTransport(status = 200, headers: Record<string, string> = {}): SseTransport {
	let controller!: ReadableStreamDefaultController<Uint8Array>;
	const stream = new ReadableStream<Uint8Array>({
		start(c) {
			controller = c;
		},
	});
	const encoder = new TextEncoder();
	return {
		response: new Response(stream, {
			status,
			headers: { 'Content-Type': 'text/event-stream', ...headers },
		}),
		push(text) {
			controller.enqueue(encoder.encode(text));
		},
		end() {
			controller.close();
		},
	};
}

class FakeWebSocket {
	static readonly CONNECTING = 0;
	static readonly OPEN = 1;
	static readonly CLOSING = 2;
	static readonly CLOSED = 3;
	static instances: FakeWebSocket[] = [];

	readyState = FakeWebSocket.CONNECTING;
	closeCalls: Array<{ code: number; reason: string }> = [];
	onopen: (() => void) | null = null;
	onmessage: ((event: { data: unknown }) => void) | null = null;
	onerror: (() => void) | null = null;
	onclose: ((event: { code: number; reason: string }) => void) | null = null;

	constructor(
		readonly url: string,
		readonly protocols: string | string[] | undefined = undefined
	) {
		FakeWebSocket.instances.push(this);
	}

	send(): void {
		throw new Error('one-way streams never send');
	}

	close(code = 1000, reason = ''): void {
		this.closeCalls.push({ code, reason });
		this.readyState = FakeWebSocket.CLOSED;
	}

	open(): void {
		this.readyState = FakeWebSocket.OPEN;
		this.onopen?.();
	}

	message(data: unknown): void {
		this.onmessage?.({ data });
	}

	serverClose(code: number, reason = ''): void {
		this.readyState = FakeWebSocket.CLOSED;
		this.onclose?.({ code, reason });
	}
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
	vi.restoreAllMocks();
});

describe('parseStreamFrames', () => {
	it('captures the id field, joins data lines, and keeps the partial tail', () => {
		const { frames, rest } = parseStreamFrames(
			'id: 12\ndata: one\ndata: two\n\n:ping\nid: 3\ndata: x\n\ndata: par'
		);
		expect(frames).toEqual([
			{ event: 'message', id: '12', data: 'one\ntwo' },
			{ event: 'message', id: '3', data: 'x' },
		]);
		expect(rest).toBe('data: par');
	});

	it('surfaces the resync event even without data lines', () => {
		const { frames } = parseStreamFrames(': ping\n\nevent: resync\ndata: {}\n\n');
		expect(frames).toEqual([{ event: 'resync', id: null, data: '{}' }]);
		const nameOnly = parseStreamFrames('event: resync\nretry: 500\n\n');
		expect(nameOnly.frames).toEqual([{ event: 'resync', id: null, data: '' }]);
	});
});

describe('parseResyncHint', () => {
	it('accepts the advisory reason and tolerates empty payloads', () => {
		expect(parseResyncHint('{"reason":"drain"}')).toEqual({ reason: 'drain' });
		expect(parseResyncHint('')).toEqual({});
		expect(parseResyncHint('not json')).toEqual({});
	});
});

describe('backoffDelayMs', () => {
	it('doubles from 500 ms and caps at 30 s', () => {
		expect([backoffDelayMs(1), backoffDelayMs(2), backoffDelayMs(3)]).toEqual([500, 1000, 2000]);
		expect(backoffDelayMs(20)).toBe(30_000);
	});
});

describe('retryAfterMs', () => {
	it('clamps delta-seconds and parses HTTP dates', () => {
		expect(retryAfterMs('7')).toBe(7000);
		expect(retryAfterMs('0')).toBe(1000);
		expect(retryAfterMs('600')).toBe(60_000);
		const now = Date.UTC(2026, 0, 1, 12);
		expect(retryAfterMs(new Date(now + 9000).toUTCString(), now)).toBe(9000);
		expect(retryAfterMs('later')).toBeNull();
		expect(retryAfterMs(null)).toBeNull();
	});
});

describe('openEventStream', () => {
	it('goes live, tracks the cursor, and resumes with Last-Event-ID after a drop', async () => {
		vi.useFakeTimers();
		const first = sseTransport();
		const second = sseTransport();
		const fetchMock = vi
			.fn<(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>>()
			.mockResolvedValueOnce(first.response)
			.mockResolvedValue(second.response);
		const frames: StreamFrame[] = [];
		const handle = tracked(
			openEventStream({
				path: '/workspaces/w1/events',
				fetchImpl: fetchMock,
				onFrame: (frame) => frames.push(frame),
			})
		);
		await vi.advanceTimersByTimeAsync(0);
		expect(handle.status()).toBe('live');
		const firstHeaders = new Headers(
			(fetchMock.mock.calls[0]?.[1] as RequestInit | undefined)?.headers
		);
		expect(firstHeaders.get('Accept')).toBe('text/event-stream');
		expect(firstHeaders.get('Last-Event-ID')).toBeNull();

		first.push('id: 42\ndata: {"workspace_id":"w1"}\n\n');
		await vi.advanceTimersByTimeAsync(0);
		expect(frames).toEqual([{ event: 'message', id: '42', data: '{"workspace_id":"w1"}' }]);

		first.end();
		await vi.advanceTimersByTimeAsync(499);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		await vi.advanceTimersByTimeAsync(1);
		await vi.advanceTimersByTimeAsync(0);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		const resumeHeaders = new Headers(
			(fetchMock.mock.calls[1]?.[1] as RequestInit | undefined)?.headers
		);
		expect(resumeHeaders.get('Last-Event-ID')).toBe('42');
		expect(handle.status()).toBe('live');
	});

	it('feature-detects an unmounted route (404) and degrades to polling without retrying', async () => {
		vi.useFakeTimers();
		const fetchMock = vi
			.fn<(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>>()
			.mockResolvedValue(
				new Response(JSON.stringify({ message: 'Not found.', code: 'NOT_FOUND' }), {
					status: 404,
					headers: { 'Content-Type': 'application/json' },
				})
			);
		const handle = tracked(
			openEventStream({ path: '/workspaces/w2/events', fetchImpl: fetchMock })
		);
		await vi.advanceTimersByTimeAsync(0);
		expect(handle.status()).toBe('polling');
		await vi.advanceTimersByTimeAsync(120_000);
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('refuses to reconnect-loop on 401 and reports polling', async () => {
		const fetchMock = vi
			.fn<(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>>()
			.mockResolvedValue(new Response('{}', { status: 401 }));
		const handle = tracked(
			openEventStream({ path: '/workspaces/w3/events', fetchImpl: fetchMock })
		);
		for (let tick = 0; tick < 5; tick += 1) await Promise.resolve();
		expect(handle.status()).toBe('polling');
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('honors Retry-After on 503 and reports polling meanwhile', async () => {
		vi.useFakeTimers();
		const capped = new Response('{}', {
			status: 503,
			headers: { 'Retry-After': '7', 'Content-Type': 'application/json' },
		});
		const live = sseTransport();
		const fetchMock = vi
			.fn<(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>>()
			.mockResolvedValueOnce(capped)
			.mockResolvedValue(live.response);
		const handle = tracked(
			openEventStream({ path: '/workspaces/w4/events', fetchImpl: fetchMock })
		);
		await vi.advanceTimersByTimeAsync(0);
		expect(handle.status()).toBe('polling');
		await vi.advanceTimersByTimeAsync(6999);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		await vi.advanceTimersByTimeAsync(1);
		await vi.advanceTimersByTimeAsync(0);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(handle.status()).toBe('live');
	});

	it('refetches on the server resync hint and re-subscribes without the cursor', async () => {
		vi.useFakeTimers();
		const first = sseTransport();
		const second = sseTransport();
		const onResync = vi.fn();
		const fetchMock = vi
			.fn<(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>>()
			.mockResolvedValueOnce(first.response)
			.mockResolvedValue(second.response);
		tracked(
			openEventStream({
				path: '/workspaces/w5/events',
				fetchImpl: fetchMock,
				onResync,
			})
		);
		await vi.advanceTimersByTimeAsync(0);
		first.push('id: 7\ndata: {"status":"running"}\n\nevent: resync\ndata: {"reason":"drain"}\n\n');
		await vi.advanceTimersByTimeAsync(499);
		expect(onResync).toHaveBeenCalledWith('server-resync', { reason: 'drain' });
		await vi.advanceTimersByTimeAsync(1);
		await vi.advanceTimersByTimeAsync(0);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		const headers = new Headers((fetchMock.mock.calls[1]?.[1] as RequestInit | undefined)?.headers);
		expect(headers.get('Last-Event-ID')).toBeNull();
	});

	it('persists the cursor across handles so a reload resumes (spec 21 2.2)', async () => {
		vi.useFakeTimers();
		const store = new Map<string, string>();
		vi.stubGlobal('sessionStorage', {
			getItem: (key: string) => store.get(key) ?? null,
			setItem: (key: string, value: string) => store.set(key, value),
			removeItem: (key: string) => store.delete(key),
		});
		const path = '/workspaces/w6/events';
		const first = sseTransport();
		const fetchA = vi
			.fn<(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>>()
			.mockResolvedValue(first.response);
		const handle = tracked(openEventStream({ path, fetchImpl: fetchA, persistCursor: true }));
		await vi.advanceTimersByTimeAsync(0);
		first.push('id: 99\ndata: {}\n\n');
		await vi.advanceTimersByTimeAsync(0);
		expect(store.get(cursorStorageKey(path))).toBe('99');
		handle.close();

		const second = sseTransport();
		const fetchB = vi
			.fn<(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>>()
			.mockResolvedValue(second.response);
		tracked(openEventStream({ path, fetchImpl: fetchB, persistCursor: true }));
		await vi.advanceTimersByTimeAsync(0);
		const headers = new Headers((fetchB.mock.calls[0]?.[1] as RequestInit | undefined)?.headers);
		expect(headers.get('Last-Event-ID')).toBe('99');
	});

	it('treats three missed heartbeats as a dead transport and resumes', async () => {
		vi.useFakeTimers();
		const first = sseTransport();
		const second = sseTransport();
		const fetchMock = vi
			.fn<(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>>()
			.mockResolvedValueOnce(first.response)
			.mockResolvedValue(second.response);
		const handle = tracked(
			openEventStream({ path: '/workspaces/w7/events', fetchImpl: fetchMock })
		);
		await vi.advanceTimersByTimeAsync(0);
		first.push('id: 5\ndata: 5\n\n: ping\n\n');
		await vi.advanceTimersByTimeAsync(0);
		expect(handle.status()).toBe('live');
		await vi.advanceTimersByTimeAsync(IDLE_TIMEOUT_MS - 1);
		expect(handle.status()).toBe('live');
		await vi.advanceTimersByTimeAsync(1);
		await vi.advanceTimersByTimeAsync(500);
		await vi.advanceTimersByTimeAsync(0);
		expect(fetchMock).toHaveBeenCalledTimes(2);
		const headers = new Headers((fetchMock.mock.calls[1]?.[1] as RequestInit | undefined)?.headers);
		expect(headers.get('Last-Event-ID')).toBe('5');
	});

	it('feeds the aggregated realtime state for the shell indicator', async () => {
		const seen: string[] = [];
		const unsubscribe = subscribeRealtime((status) => seen.push(status));
		const transport = sseTransport();
		const fetchMock = vi
			.fn<(input: RequestInfo | URL, init?: RequestInit) => Promise<Response>>()
			.mockResolvedValue(transport.response);
		const handle = tracked(
			openEventStream({ path: '/workspaces/w8/events', fetchImpl: fetchMock })
		);
		await Promise.resolve();
		await Promise.resolve();
		expect(handle.status()).toBe('live');
		expect(seen.at(-1)).toBe('live');
		handle.close();
		expect(seen.at(-1)).toBe('polling');
		unsubscribe();
	});
});

describe('openResilientSocket', () => {
	it('reconnects with backoff after a live socket closes', async () => {
		vi.useFakeTimers();
		FakeWebSocket.instances = [];
		const onMessage = vi.fn();
		const handle = tracked(
			openResilientSocket({
				url: 'wss://example.test/api/v1/workspaces/w1/events-ws',
				onMessage,
				WebSocketImpl: FakeWebSocket as unknown as typeof WebSocket,
			})
		);
		await vi.advanceTimersByTimeAsync(0);
		const first = FakeWebSocket.instances[0];
		first.open();
		expect(handle.status()).toBe('live');
		first.message('{"build_id":"b1"}');
		expect(onMessage).toHaveBeenCalledWith('{"build_id":"b1"}');
		first.serverClose(1001, 'going away');
		expect(handle.status()).toBe('reconnecting');
		await vi.advanceTimersByTimeAsync(500);
		expect(FakeWebSocket.instances).toHaveLength(2);
		expect(handle.status()).toBe('reconnecting');
	});

	it('degrades to polling when the handshake never succeeds (auth refused before 101)', async () => {
		vi.useFakeTimers();
		FakeWebSocket.instances = [];
		const handle = tracked(
			openResilientSocket({
				url: 'wss://example.test/api/v1/workspaces/w2/events-ws',
				WebSocketImpl: FakeWebSocket as unknown as typeof WebSocket,
			})
		);
		await vi.advanceTimersByTimeAsync(0);
		FakeWebSocket.instances[0].serverClose(1006);
		await vi.advanceTimersByTimeAsync(500);
		FakeWebSocket.instances[1].serverClose(1006);
		await vi.advanceTimersByTimeAsync(1000);
		FakeWebSocket.instances[2].serverClose(1006);
		await vi.advanceTimersByTimeAsync(1000);
		expect(handle.status()).toBe('polling');
		expect(FakeWebSocket.instances).toHaveLength(3);
	});

	it('detaches handlers and does not reconnect on close()', () => {
		FakeWebSocket.instances = [];
		const handle = openResilientSocket({
			url: 'wss://example.test/api/v1/workspaces/w3/events-ws',
			WebSocketImpl: FakeWebSocket as unknown as typeof WebSocket,
		});
		const socket = FakeWebSocket.instances[0];
		socket.open();
		handle.close();
		expect(socket.closeCalls).toEqual([{ code: 1000, reason: 'client closed' }]);
		expect(socket.onclose).toBeNull();
		expect(handle.status()).toBe('idle');
	});
});
