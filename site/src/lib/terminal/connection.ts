import { decodeControl, encodeControl, isUuid } from './protocol';
import type { TerminalConnectionState } from './status';

/**
 * Wire subprotocol the control plane requires on terminal upgrades. The
 * handshake fails closed when the browser does not offer it.
 */
export const TERMINAL_AUTH_PROTOCOL = 'libredev-auth.v1';

/** Callbacks for output, lifecycle transitions, and fatal errors. */
export interface TerminalConnectionHooks {
	onOutput: (data: Uint8Array) => void;
	onReady: (session: string) => void;
	onExit: (code: number | null) => void;
	onState: (state: TerminalConnectionState, latencyMs: number | null) => void;
	onError: (message: string) => void;
}

/** Session identity, attach URL factory, and lifecycle callbacks. */
export interface TerminalConnectionOptions {
	session: string;
	url: () => string | Promise<string>;
	hooks: TerminalConnectionHooks;
}

interface Dimensions {
	cols: number;
	rows: number;
}

/** Own one reconnecting browser WebSocket and its terminal protocol. */
export class TerminalConnection {
	private readonly options: TerminalConnectionOptions;
	private readonly encoder = new globalThis.TextEncoder();
	private socket: WebSocket | null = null;
	private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
	private generation = 0;
	private attempts = 0;
	private startedAt = 0;
	private connecting = false;
	private stopped = false;
	private disposed = false;
	private exitNotified = false;
	private latestResize: Dimensions | null = null;

	constructor(options: TerminalConnectionOptions) {
		if (!isUuid(options.session)) throw new Error('Terminal session must be a UUID');
		this.options = options;
	}

	/** Start connecting, or retry after a fatal configuration or protocol error. */
	start(): void {
		if (this.disposed || this.connecting || this.socket || this.reconnectTimer) return;
		this.stopped = false;
		this.exitNotified = false;
		this.attempts = 0;
		this.options.hooks.onState('connecting', null);
		void this.open();
	}

	/** Stop reconnecting and close the active socket. */
	dispose(): void {
		this.disposed = true;
		this.stopped = true;
		this.connecting = false;
		this.generation += 1;
		this.clearReconnectTimer();
		const socket = this.socket;
		this.socket = null;
		if (socket) {
			this.detach(socket);
			closeSocket(socket, 1000, 'client closed');
		}
	}

	/** Send UTF-8 terminal input when the socket is open. */
	sendInput(data: string): boolean {
		const socket = this.openSocket();
		if (!socket) return false;
		socket.send(this.encoder.encode(data));
		return true;
	}

	/** Remember the latest size and send it immediately when possible. */
	resize(cols: number, rows: number): void {
		if (
			!Number.isInteger(cols) ||
			!Number.isInteger(rows) ||
			cols < 1 ||
			rows < 1 ||
			cols > 1000 ||
			rows > 1000
		) {
			throw new Error('Terminal dimensions are invalid');
		}
		this.latestResize = { cols, rows };
		const socket = this.openSocket();
		if (socket) socket.send(encodeControl({ type: 'resize', cols, rows }));
	}

	private openSocket(): WebSocket | null {
		return this.socket?.readyState === globalThis.WebSocket.OPEN ? this.socket : null;
	}

	private async open(): Promise<void> {
		if (this.disposed || this.stopped || this.connecting || this.socket) return;
		this.connecting = true;
		const generation = ++this.generation;
		this.startedAt = globalThis.performance.now();
		let url: string;
		try {
			url = await this.options.url();
			validateSocketUrl(url, this.options.session);
		} catch (error) {
			if (generation === this.generation) {
				this.connecting = false;
				this.fail(errorMessage(error));
			}
			return;
		}
		if (generation !== this.generation || this.disposed) return;
		this.connecting = false;
		let socket: WebSocket;
		try {
			socket = new globalThis.WebSocket(url, [TERMINAL_AUTH_PROTOCOL]);
		} catch (error) {
			this.fail(errorMessage(error));
			return;
		}
		this.socket = socket;
		socket.binaryType = 'arraybuffer';
		socket.onopen = () => {
			if (!this.isCurrent(generation, socket)) return;
			this.options.hooks.onState(
				'connected',
				Math.max(0, Math.round(globalThis.performance.now() - this.startedAt))
			);
			if (this.latestResize) {
				socket.send(
					encodeControl({
						type: 'resize',
						cols: this.latestResize.cols,
						rows: this.latestResize.rows,
					})
				);
			}
		};
		socket.onmessage = (event) => {
			if (!this.isCurrent(generation, socket)) return;
			const data: unknown = event.data;
			if (typeof data === 'string') {
				this.handleControl(data, generation, socket);
			} else if (data instanceof ArrayBuffer) {
				this.options.hooks.onOutput(new Uint8Array(data));
			} else if (data instanceof Blob) {
				void data
					.arrayBuffer()
					.then((buffer) => {
						if (this.isCurrent(generation, socket)) {
							this.options.hooks.onOutput(new Uint8Array(buffer));
						}
					})
					.catch(() => {
						if (this.isCurrent(generation, socket)) {
							this.fail('Could not read terminal output');
						}
					});
			} else {
				this.fail('Unsupported terminal output frame');
			}
		};
		socket.onerror = () => {
			if (this.isCurrent(generation, socket)) closeSocket(socket);
		};
		socket.onclose = (event) => {
			if (!this.isCurrent(generation, socket)) return;
			this.socket = null;
			if (event.code === 4000) {
				this.stopped = true;
				this.notifyExit(parseExitCode(event.reason));
				this.options.hooks.onState('exited', null);
				return;
			}
			if (!this.stopped && !this.disposed) this.scheduleReconnect();
		};
	}

	private handleControl(data: string, generation: number, socket: WebSocket): void {
		try {
			const control = decodeControl(data);
			switch (control.type) {
				case 'ready':
					if (control.session !== this.options.session) {
						this.fail('Terminal ready frame changed the session');
						return;
					}
					this.attempts = 0;
					this.options.hooks.onReady(control.session);
					return;
				case 'exit':
					this.stopped = true;
					this.notifyExit(control.code);
					this.options.hooks.onState('exited', null);
					closeSocket(socket, 1000, 'terminal exited');
					return;
				case 'resize':
					this.fail('Terminal sent a server-only control frame');
			}
		} catch {
			this.fail('Invalid terminal control frame');
		}
	}

	private notifyExit(code: number | null): void {
		if (this.exitNotified) return;
		this.exitNotified = true;
		this.options.hooks.onExit(code);
	}

	private scheduleReconnect(): void {
		if (this.stopped || this.disposed || this.reconnectTimer) return;
		this.attempts += 1;
		this.options.hooks.onState('reconnecting', null);
		const delay = Math.min(5000, 500 * 2 ** (this.attempts - 1));
		this.reconnectTimer = globalThis.setTimeout(() => {
			this.reconnectTimer = null;
			void this.open();
		}, delay);
	}

	private fail(message: string): void {
		if (this.disposed) return;
		this.stopped = true;
		this.connecting = false;
		this.generation += 1;
		this.clearReconnectTimer();
		const socket = this.socket;
		this.socket = null;
		if (socket) {
			this.detach(socket);
			closeSocket(socket, 1008, 'terminal protocol error');
		}
		this.options.hooks.onState('disconnected', null);
		this.options.hooks.onError(message);
	}

	private isCurrent(generation: number, socket: WebSocket): boolean {
		return generation === this.generation && this.socket === socket && !this.disposed;
	}

	private detach(socket: WebSocket): void {
		socket.onopen = null;
		socket.onmessage = null;
		socket.onerror = null;
		socket.onclose = null;
	}

	private clearReconnectTimer(): void {
		if (this.reconnectTimer) globalThis.clearTimeout(this.reconnectTimer);
		this.reconnectTimer = null;
	}
}

function validateSocketUrl(raw: string, session: string): void {
	const url = new URL(raw);
	if (url.protocol !== 'ws:' && url.protocol !== 'wss:') {
		throw new Error('Terminal URL must use WebSocket transport');
	}
	if (url.searchParams.get('session') !== session) {
		throw new Error('Terminal URL changed the reconnect session');
	}
}

function parseExitCode(reason: string): number | null {
	if (!reason.trim()) return null;
	const code = Number(reason);
	return Number.isInteger(code) ? code : null;
}

function errorMessage(error: unknown): string {
	return error instanceof Error ? error.message : 'Could not open the terminal connection';
}

function closeSocket(socket: WebSocket, code = 1000, reason = ''): void {
	try {
		socket.close(code, reason);
	} catch {
		// The browser can close a connecting socket before close() is accepted.
	}
}
