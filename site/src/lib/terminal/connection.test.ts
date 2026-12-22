import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { TerminalConnection, type TerminalConnectionHooks } from './connection';

const SESSION = '123e4567-e89b-42d3-a456-426614174000';
const OTHER_SESSION = '123e4567-e89b-42d3-a456-426614174001';
const urlFor = (session = SESSION) =>
	`wss://example.com/api/v1/agents/123e4567-e89b-42d3-a456-426614174002/terminal?session=${session}`;

interface FakeCloseEvent {
	code: number;
	reason: string;
}

class FakeWebSocket {
	static readonly CONNECTING = 0;
	static readonly OPEN = 1;
	static readonly CLOSING = 2;
	static readonly CLOSED = 3;
	static instances: FakeWebSocket[] = [];

	readonly sent: Array<string | Uint8Array> = [];
	readonly closeCalls: FakeCloseEvent[] = [];
	readyState = FakeWebSocket.CONNECTING;
	binaryType = 'blob';
	onopen: (() => void) | null = null;
	onmessage: ((event: { data: unknown }) => void) | null = null;
	onerror: (() => void) | null = null;
	onclose: ((event: FakeCloseEvent) => void) | null = null;

	constructor(
		readonly url: string,
		readonly protocols: string | string[] | undefined = undefined
	) {
		FakeWebSocket.instances.push(this);
	}

	send(data: string | Uint8Array): void {
		if (this.readyState !== FakeWebSocket.OPEN) throw new Error('Socket is not open');
		this.sent.push(data);
	}

	close(code = 1000, reason = ''): void {
		this.closeCalls.push({ code, reason });
		this.serverClose(code, reason);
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

function makeHooks(): TerminalConnectionHooks {
	return {
		onOutput: vi.fn(),
		onReady: vi.fn(),
		onExit: vi.fn(),
		onState: vi.fn(),
		onError: vi.fn(),
	};
}

async function flush(): Promise<void> {
	await Promise.resolve();
	await Promise.resolve();
	await Promise.resolve();
}

beforeEach(() => {
	FakeWebSocket.instances = [];
	vi.stubGlobal('WebSocket', FakeWebSocket);
});

afterEach(() => {
	vi.useRealTimers();
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

describe('TerminalConnection', () => {
	it('offers the control-plane auth subprotocol on the upgrade handshake', async () => {
		const connection = new TerminalConnection({
			session: SESSION,
			url: () => urlFor(),
			hooks: makeHooks(),
		});
		connection.start();
		await flush();
		expect(FakeWebSocket.instances[0].protocols).toEqual(['libredev-auth.v1']);
		connection.dispose();
	});

	it('sends UTF-8 input and replays only the latest resize after reconnecting', async () => {
		vi.useFakeTimers();
		const hooks = makeHooks();
		const connection = new TerminalConnection({ session: SESSION, url: () => urlFor(), hooks });
		connection.start();
		await flush();
		const first = FakeWebSocket.instances[0];
		connection.resize(100, 30);
		expect(first.sent).toEqual([]);
		first.open();
		expect(first.sent).toEqual(['{"type":"resize","cols":100,"rows":30}']);
		expect(connection.sendInput('A\u0000\u2603')).toBe(true);
		expect(first.sent[1]).toEqual(new TextEncoder().encode('A\u0000\u2603'));

		first.serverClose(1006);
		connection.resize(120, 40);
		connection.resize(132, 43);
		await vi.advanceTimersByTimeAsync(500);
		await flush();
		const second = FakeWebSocket.instances[1];
		second.open();
		expect(second.sent).toEqual(['{"type":"resize","cols":132,"rows":43}']);
		connection.dispose();
	});

	it('uses exponential reconnect backoff capped at five seconds', async () => {
		vi.useFakeTimers();
		const connection = new TerminalConnection({
			session: SESSION,
			url: () => urlFor(),
			hooks: makeHooks(),
		});
		connection.start();
		await flush();
		expect(FakeWebSocket.instances).toHaveLength(1);

		for (const [index, delay] of [500, 1000, 2000, 4000, 5000, 5000].entries()) {
			FakeWebSocket.instances[index].serverClose(1006);
			await vi.advanceTimersByTimeAsync(delay - 1);
			expect(FakeWebSocket.instances).toHaveLength(index + 1);
			await vi.advanceTimersByTimeAsync(1);
			await flush();
			expect(FakeWebSocket.instances).toHaveLength(index + 2);
		}
		connection.dispose();
	});

	it('rejects a reconnect URL that changes the session', async () => {
		vi.useFakeTimers();
		const hooks = makeHooks();
		let attempt = 0;
		const connection = new TerminalConnection({
			session: SESSION,
			url: () => urlFor(++attempt === 1 ? SESSION : OTHER_SESSION),
			hooks,
		});
		connection.start();
		await flush();
		FakeWebSocket.instances[0].serverClose(1006);
		await vi.advanceTimersByTimeAsync(500);
		await flush();
		expect(FakeWebSocket.instances).toHaveLength(1);
		expect(hooks.onError).toHaveBeenCalledWith('Terminal URL changed the reconnect session');
		expect(hooks.onState).toHaveBeenLastCalledWith('disconnected', null);
		await vi.advanceTimersByTimeAsync(10_000);
		expect(FakeWebSocket.instances).toHaveLength(1);
	});

	it('treats a ready frame for another session as a fatal protocol error', async () => {
		vi.useFakeTimers();
		const hooks = makeHooks();
		const connection = new TerminalConnection({ session: SESSION, url: () => urlFor(), hooks });
		connection.start();
		await flush();
		const socket = FakeWebSocket.instances[0];
		socket.open();
		socket.message(`{"type":"ready","session":"${OTHER_SESSION}"}`);
		expect(hooks.onError).toHaveBeenCalledWith('Terminal ready frame changed the session');
		expect(hooks.onState).toHaveBeenLastCalledWith('disconnected', null);
		expect(socket.closeCalls).toEqual([{ code: 1008, reason: 'terminal protocol error' }]);
		await vi.advanceTimersByTimeAsync(10_000);
		expect(FakeWebSocket.instances).toHaveLength(1);
	});

	it('notifies exit once and never reconnects after an exit frame or close code 4000', async () => {
		vi.useFakeTimers();
		for (const mode of ['frame', 'close'] as const) {
			FakeWebSocket.instances = [];
			const hooks = makeHooks();
			const connection = new TerminalConnection({ session: SESSION, url: () => urlFor(), hooks });
			connection.start();
			await flush();
			const socket = FakeWebSocket.instances[0];
			socket.open();
			if (mode === 'frame') {
				socket.message('{"type":"exit","code":7}');
				socket.serverClose(1000);
			} else {
				socket.serverClose(4000, '9');
			}
			expect(hooks.onExit).toHaveBeenCalledOnce();
			expect(hooks.onExit).toHaveBeenCalledWith(mode === 'frame' ? 7 : 9);
			expect(hooks.onState).toHaveBeenLastCalledWith('exited', null);
			await vi.advanceTimersByTimeAsync(10_000);
			expect(FakeWebSocket.instances).toHaveLength(1);
			connection.dispose();
		}
	});

	it('cancels reconnects and ignores stale handlers when disposed', async () => {
		vi.useFakeTimers();
		const hooks = makeHooks();
		const connection = new TerminalConnection({ session: SESSION, url: () => urlFor(), hooks });
		connection.start();
		await flush();
		const socket = FakeWebSocket.instances[0];
		const staleMessage = socket.onmessage;
		socket.serverClose(1006);
		connection.dispose();
		staleMessage?.({ data: new ArrayBuffer(1) });
		await vi.advanceTimersByTimeAsync(10_000);
		expect(FakeWebSocket.instances).toHaveLength(1);
		expect(hooks.onOutput).not.toHaveBeenCalled();
		expect(hooks.onError).not.toHaveBeenCalled();
	});

	it('does not let a stale blob read failure disconnect a replacement socket', async () => {
		vi.useFakeTimers();
		const hooks = makeHooks();
		const connection = new TerminalConnection({ session: SESSION, url: () => urlFor(), hooks });
		connection.start();
		await flush();
		const first = FakeWebSocket.instances[0];
		let rejectRead: ((error: Error) => void) | undefined;
		const blob = new Blob(['output']);
		vi.spyOn(blob, 'arrayBuffer').mockReturnValue(
			new Promise<ArrayBuffer>((_resolve, reject) => {
				rejectRead = reject;
			})
		);
		first.message(blob);
		first.serverClose(1006);
		await vi.advanceTimersByTimeAsync(500);
		await flush();
		const second = FakeWebSocket.instances[1];
		rejectRead?.(new Error('read failed'));
		await flush();
		expect(hooks.onError).not.toHaveBeenCalled();
		second.open();
		expect(hooks.onState).toHaveBeenLastCalledWith('connected', expect.any(Number));
		connection.dispose();
	});
});
