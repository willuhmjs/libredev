/**
 * Resilient event-stream client (spec 21 sections 2.2-2.5). One place owns
 * how the site opens SSE and WebSocket connections:
 *
 * - SSE rides fetch streams (the `builds.ts` precedent): cookie credentials
 *   and spec-17 error handling stay identical to the JSON client, and,
 *   unlike EventSource, the client can send and receive what the contract
 *   needs (`Last-Event-ID` on resume, `Retry-After` on 503).
 * - Reconnect carries `Last-Event-ID` so the server's subscribe-before-
 *   query resume runs (spec 21 section 2.2). The cursor optionally survives
 *   a page reload through sessionStorage.
 * - A terminal `event: resync` (gap or drain close, spec 21 sections
 *   2.2/2.5) means refetch everything affected and re-establish from
 *   scratch: wake-only streams cannot patch, only re-query.
 * - 503 (per-endpoint caps, spec 21 section 2.4) backs off honoring
 *   `Retry-After`; 404/405/501 means the route is not mounted, so the
 *   stream permanently degrades to `polling` and callers' existing refetch
 *   intervals stay authoritative. The app must keep working against
 *   servers that predate the realtime lane.
 * - Idle detection: the server heartbeats every 15 s (spec 21 section 2.2);
 *   three missed frames count as a dead transport and trigger a resume.
 *
 * Aggregated status feeds the shell indicator (`realtime-status.svelte`):
 * `live` when any stream streams, `reconnecting` while a dropped stream
 * backs off, `polling` whenever REST polling is the freshest source.
 */

import { API_BASE } from './client';
import type { ResyncHint } from './types.gen';

/** Terminal resync hint event name (spec 21 sections 2.2 and 2.5). */
export const RESYNC_EVENT = 'resync';

/** Server heartbeat cadence (spec 21 section 2.2); three misses = dead. */
export const HEARTBEAT_INTERVAL_MS = 15_000;
export const IDLE_TIMEOUT_MS = HEARTBEAT_INTERVAL_MS * 3;

const BACKOFF_BASE_MS = 500;
const BACKOFF_CAP_MS = 30_000;
const RETRY_AFTER_FLOOR_MS = 1_000;
const RETRY_AFTER_CAP_MS = 60_000;

/**
 * What the shell may honestly claim about stream delivery. `polling` is
 * the degraded-but-honest state: streams are unavailable (not mounted,
 * refused, or capped) or permanently given up, and refetch intervals are
 * the source of truth.
 */
export type StreamStatus = 'idle' | 'live' | 'reconnecting' | 'polling';

/** Why a full refetch was demanded. */
export type ResyncReason = 'server-resync' | 'resume-rejected';

export interface StreamFrame {
	/** Event name; `message` for unnamed data frames. */
	event: string;
	/** Resume cursor from the frame's `id:` field, when the server sent one. */
	id: string | null;
	/** Joined `data:` lines (single `\n` separators). */
	data: string;
}

/**
 * Incremental SSE frame parser with `id:` capture (the `builds.ts` parser
 * predates resume support and drops the cursor). Comment lines (the 15 s
 * `ping` keep-alives) are ignored per the SSE spec, except that a named
 * `resync` event is surfaced even with no data lines: the hint is the name.
 */
export function parseStreamFrames(buffer: string): { frames: StreamFrame[]; rest: string } {
	const normalized = buffer.replaceAll('\r\n', '\n');
	const boundary = normalized.lastIndexOf('\n\n');
	if (boundary === -1) return { frames: [], rest: normalized };
	const complete = normalized.slice(0, boundary);
	const rest = normalized.slice(boundary + 2);
	const frames: StreamFrame[] = [];
	for (const block of complete.split('\n\n')) {
		if (!block.trim()) continue;
		let event = 'message';
		let id: string | null = null;
		const dataLines: string[] = [];
		for (const line of block.split('\n')) {
			if (!line || line.startsWith(':')) continue;
			const colon = line.indexOf(':');
			const field = colon === -1 ? line : line.slice(0, colon);
			let value = colon === -1 ? '' : line.slice(colon + 1);
			if (value.startsWith(' ')) value = value.slice(1);
			if (field === 'event') event = value;
			else if (field === 'id') id = value;
			else if (field === 'data') dataLines.push(value);
		}
		if (dataLines.length > 0 || event === RESYNC_EVENT) {
			frames.push({ event, id, data: dataLines.join('\n') });
		}
	}
	return { frames, rest };
}

/** Parse the optional `resync` payload; tolerant of an empty data frame. */
export function parseResyncHint(data: string): ResyncHint {
	try {
		const parsed = JSON.parse(data) as { reason?: unknown };
		return typeof parsed?.reason === 'string' ? { reason: parsed.reason } : {};
	} catch {
		return {};
	}
}

/** Exponential reconnect backoff: 500 ms doubling, capped at 30 s. */
export function backoffDelayMs(attempt: number): number {
	return Math.min(BACKOFF_BASE_MS * 2 ** Math.max(0, attempt - 1), BACKOFF_CAP_MS);
}

/**
 * Parse a `Retry-After` header (delta-seconds or HTTP date) into
 * milliseconds clamped to [1 s, 60 s]; null when absent or unparseable so
 * callers fall back to their own backoff. Spec 21 section 2.4 emits 503
 * with `Retry-After`; the client must wait, not hammer the replica.
 */
export function retryAfterMs(header: string | null, now = Date.now()): number | null {
	if (!header) return null;
	const trimmed = header.trim();
	if (!trimmed) return null;
	if (/^\d+(\.\d+)?$/.test(trimmed)) {
		return clampMs(Number(trimmed) * 1000);
	}
	const at = Date.parse(trimmed);
	return Number.isNaN(at) ? null : clampMs(at - now);
}

function clampMs(ms: number): number {
	return Math.min(Math.max(ms, RETRY_AFTER_FLOOR_MS), RETRY_AFTER_CAP_MS);
}

// ---------------------------------------------------------------------------
// Aggregated connection state (drives the shell indicator)
// ---------------------------------------------------------------------------

const statuses = new Map<string, StreamStatus>();
const listeners = new Set<(status: StreamStatus) => void>();

/**
 * Roll-up for the indicator: any live stream is `live`; else a backing-off
 * stream is `reconnecting`; else `polling` (also when no stream is open at
 * all, which is the honest label for a server without realtime routes).
 */
export function aggregateRealtimeStatus(): StreamStatus {
	let reconnecting = false;
	for (const status of statuses.values()) {
		if (status === 'live') return 'live';
		if (status === 'reconnecting') reconnecting = true;
	}
	return reconnecting ? 'reconnecting' : 'polling';
}

/** Svelte-store-compatible subscription; fires immediately. */
export function subscribeRealtime(listener: (status: StreamStatus) => void): () => void {
	listeners.add(listener);
	listener(aggregateRealtimeStatus());
	return () => listeners.delete(listener);
}

function publishRealtime(key: string, status: StreamStatus): void {
	if (status === 'idle') statuses.delete(key);
	else statuses.set(key, status);
	for (const listener of listeners) listener(aggregateRealtimeStatus());
}

// ---------------------------------------------------------------------------
// SSE client
// ---------------------------------------------------------------------------

/** sessionStorage key under which a persisted cursor survives a reload. */
export function cursorStorageKey(path: string): string {
	return `libredev.sse.cursor:${path}`;
}

function readStoredCursor(path: string, enabled: boolean): string | null {
	if (!enabled || typeof sessionStorage === 'undefined') return null;
	try {
		return sessionStorage.getItem(cursorStorageKey(path));
	} catch {
		return null;
	}
}

function writeStoredCursor(path: string, enabled: boolean, id: string | null): void {
	if (!enabled || typeof sessionStorage === 'undefined') return;
	try {
		if (id === null) sessionStorage.removeItem(cursorStorageKey(path));
		else sessionStorage.setItem(cursorStorageKey(path), id);
	} catch {
		// Private-mode storage failures only cost reload continuity.
	}
}

export interface EventStreamOptions {
	/** Path relative to `/api/v1`, e.g. `/workspaces/{id}/events`. */
	path: string;
	/** Registry key for the aggregated status; defaults to `path`. */
	key?: string;
	/** Every non-`resync` data frame, in arrival order. */
	onFrame?: (frame: StreamFrame) => void;
	/**
	 * Full-refetch demand (spec 21 section 2.1 rule 1): the server sent a
	 * terminal `resync`, or rejected a resume. Callers invalidate the
	 * queries the stream feeds, then the client re-subscribes from scratch.
	 */
	onResync?: (reason: ResyncReason, hint: ResyncHint) => void;
	onStatus?: (status: StreamStatus) => void;
	/** Keep the resume cursor in sessionStorage so reloads resume (spec 21 section 2.2). */
	persistCursor?: boolean;
	idleTimeoutMs?: number;
	fetchImpl?: typeof globalThis.fetch;
}

export interface StreamHandle {
	/** Stop reconnecting and close the transport; safe to call repeatedly. */
	close(): void;
	status(): StreamStatus;
}

/**
 * Open a resilient SSE stream. Opens immediately; survives drops with
 * exponential backoff; resumes with `Last-Event-ID`; honors `Retry-After`
 * on 503; permanently degrades to `polling` when the route is not mounted
 * or refuses the session (feature detection, never a crash).
 */
export function openEventStream(options: EventStreamOptions): StreamHandle {
	const doFetch = options.fetchImpl ?? globalThis.fetch;
	const key = options.key ?? options.path;
	const url = `${API_BASE}${options.path}`;
	const idleTimeoutMs = options.idleTimeoutMs ?? IDLE_TIMEOUT_MS;
	const persist = options.persistCursor ?? false;

	let lastEventId: string | null = readStoredCursor(options.path, persist);
	let attempt = 0;
	let closed = false;
	let stopped = false;
	let pollFallback = false;
	let status: StreamStatus = 'idle';
	let controller: AbortController | null = null;
	let timer: ReturnType<typeof setTimeout> | null = null;

	const setStatus = (next: StreamStatus) => {
		if (closed || status === next) return;
		status = next;
		publishRealtime(key, next);
		options.onStatus?.(next);
	};

	const schedule = (delayMs: number) => {
		if (closed || stopped) return;
		if (timer) clearTimeout(timer);
		timer = setTimeout(() => {
			timer = null;
			void connect();
		}, delayMs);
	};

	const adoptCursor = (id: string) => {
		lastEventId = id;
		writeStoredCursor(options.path, persist, id);
	};

	const dropCursor = () => {
		lastEventId = null;
		writeStoredCursor(options.path, persist, null);
	};

	const connect = async (): Promise<void> => {
		if (closed || stopped) return;
		// While capped (503 seen), polling stays the honest label across
		// retry attempts; a successful open clears the fallback.
		if (!pollFallback) setStatus('reconnecting');
		const abort = new AbortController();
		controller = abort;
		let response: Response;
		try {
			response = await doFetch(url, {
				method: 'GET',
				credentials: 'include',
				headers: {
					Accept: 'text/event-stream',
					...(lastEventId ? { 'Last-Event-ID': lastEventId } : {}),
				},
				signal: abort.signal,
			});
		} catch {
			if (closed) return;
			attempt += 1;
			schedule(backoffDelayMs(attempt));
			return;
		}
		if (closed) return;

		// Feature detection: an unmounted realtime lane must fall back to
		// polling silently. The spec-17 router answers unmatched paths with
		// 404, and unimplemented verbs with 405/501.
		if (response.status === 404 || response.status === 405 || response.status === 501) {
			stopped = true;
			setStatus('polling');
			return;
		}
		// Auth refusals will be rendered by the REST layer; reconnecting
		// cannot fix them.
		if (response.status === 401 || response.status === 403) {
			stopped = true;
			dropCursor();
			setStatus('polling');
			return;
		}
		// Connection caps and drain (spec 21 section 2.4): stay honest about
		// delivering via polling, and retry when the replica says it may fit.
		if (response.status === 503) {
			pollFallback = true;
			setStatus('polling');
			attempt += 1;
			schedule(retryAfterMs(response.headers.get('Retry-After')) ?? backoffDelayMs(attempt));
			return;
		}
		// A rejected resume: the server cannot place our cursor, so refetch
		// and re-subscribe from scratch (spec 21 section 2.2).
		if (!response.ok && lastEventId) {
			dropCursor();
			options.onResync?.('resume-rejected', {});
			attempt = 0;
			setStatus('reconnecting');
			schedule(backoffDelayMs(1));
			return;
		}
		if (!response.ok) {
			attempt += 1;
			schedule(backoffDelayMs(attempt));
			return;
		}
		if (!response.body) {
			attempt += 1;
			schedule(backoffDelayMs(attempt));
			return;
		}

		attempt = 0;
		pollFallback = false;
		setStatus('live');

		const reader = response.body.getReader();
		const decoder = new TextDecoder();
		let buffer = '';
		let resynced = false;
		try {
			for (;;) {
				if (closed) return;
				const { done, value } = await readWithIdle(reader, abort, idleTimeoutMs);
				if (done) break;
				buffer += decoder.decode(value, { stream: true });
				const parsed = parseStreamFrames(buffer);
				buffer = parsed.rest;
				for (const frame of parsed.frames) {
					if (frame.id) adoptCursor(frame.id);
					if (frame.event === RESYNC_EVENT) {
						// Terminal hint: refetch, drop the cursor, and
						// re-establish from scratch (spec 21 sections 2.2/2.5).
						dropCursor();
						resynced = true;
						options.onResync?.('server-resync', parseResyncHint(frame.data));
					} else {
						options.onFrame?.(frame);
					}
				}
				if (resynced) break;
			}
		} catch {
			// Idle abort, network error, or close(): fall through to reconnect.
		}
		if (closed) return;
		if (resynced) attempt = 0;
		else attempt += 1;
		setStatus('reconnecting');
		schedule(backoffDelayMs(resynced ? 1 : attempt));
	};

	void connect();

	return {
		close() {
			closed = true;
			if (timer) clearTimeout(timer);
			timer = null;
			controller?.abort();
			controller = null;
			status = 'idle';
			publishRealtime(key, 'idle');
		},
		status: () => status,
	};
}

/**
 * `reader.read()` bounded by an idle timeout. The server interleaves a
 * comment heartbeat every 15 s (spec 21 section 2.2); no bytes for three
 * intervals means the transport is dead, so the read is aborted and the
 * reconnect resumes with `Last-Event-ID`.
 */
async function readWithIdle(
	reader: ReadableStreamDefaultReader<Uint8Array>,
	abort: AbortController,
	timeoutMs: number
): Promise<ReadableStreamReadResult<Uint8Array>> {
	if (timeoutMs <= 0) return reader.read();
	return new Promise((resolve, reject) => {
		const timer = setTimeout(() => {
			abort.abort();
			const error = new Error('event stream idle');
			error.name = 'AbortError';
			reject(error);
		}, timeoutMs);
		reader.read().then(
			(result) => {
				clearTimeout(timer);
				resolve(result);
			},
			(error: unknown) => {
				clearTimeout(timer);
				reject(error);
			}
		);
	});
}

// ---------------------------------------------------------------------------
// WebSocket client
// ---------------------------------------------------------------------------

/**
 * Subprotocol for header-token WS clients (spec 21 section 2.3). Browser
 * sockets ride the session cookie and need no subprotocol; the terminal
 * lane passes this one explicitly.
 */
export const WS_AUTH_PROTOCOL = 'libredev-auth.v1';

export interface SocketOptions {
	url: string | (() => string | Promise<string>);
	protocols?: string[];
	/** Every text frame; one-way streams ignore client frames (spec 21 2.4 closes 1008). */
	onMessage?: (data: string) => void;
	onStatus?: (status: StreamStatus) => void;
	key?: string;
	/**
	 * Consecutive never-opened handshake failures before degrading to
	 * polling. A browser WebSocket cannot read the pre-101 401/403/503
	 * response (spec 21 section 2.3 answers refusals as plain HTTP), so
	 * repeated refusals are indistinguishable from an outage; after this
	 * many the client stops honestly and reports `polling`, where the REST
	 * twin renders the real error.
	 */
	maxInitialFailures?: number;
	WebSocketImpl?: typeof globalThis.WebSocket;
}

/** Open a resilient one-way WebSocket with the same backoff honesty as SSE. */
export function openResilientSocket(options: SocketOptions): StreamHandle {
	const Socket = options.WebSocketImpl ?? globalThis.WebSocket;
	const key = options.key ?? (typeof options.url === 'string' ? options.url : 'websocket');
	const maxInitialFailures = options.maxInitialFailures ?? 3;

	let attempt = 0;
	let openedOnce = false;
	let closed = false;
	let stopped = false;
	let status: StreamStatus = 'idle';
	let socket: WebSocket | null = null;
	let timer: ReturnType<typeof setTimeout> | null = null;

	const setStatus = (next: StreamStatus) => {
		if (closed || status === next) return;
		status = next;
		publishRealtime(key, next);
		options.onStatus?.(next);
	};

	const schedule = (delayMs: number) => {
		if (closed || stopped) return;
		if (timer) clearTimeout(timer);
		timer = setTimeout(() => {
			timer = null;
			void open();
		}, delayMs);
	};

	const open = async (): Promise<void> => {
		if (closed || stopped) return;
		setStatus('reconnecting');
		let url: string;
		try {
			url = typeof options.url === 'string' ? options.url : await options.url();
		} catch {
			stopped = true;
			setStatus('polling');
			return;
		}
		if (closed || stopped) return;
		let candidate: WebSocket;
		try {
			candidate = options.protocols?.length ? new Socket(url, options.protocols) : new Socket(url);
		} catch {
			stopped = true;
			setStatus('polling');
			return;
		}
		socket = candidate;
		candidate.onopen = () => {
			if (socket !== candidate || closed) return;
			openedOnce = true;
			attempt = 0;
			setStatus('live');
		};
		candidate.onmessage = (event: MessageEvent) => {
			if (socket !== candidate || closed) return;
			if (typeof event.data === 'string') options.onMessage?.(event.data);
		};
		candidate.onerror = () => {
			// onclose follows and carries the retry decision.
		};
		candidate.onclose = () => {
			if (socket !== candidate) return;
			socket = null;
			if (closed || stopped) return;
			attempt += 1;
			if (!openedOnce && attempt >= maxInitialFailures) {
				// Never opened: an auth/Origin refusal (spec 21 section 2.3
				// refuses before 101) is more likely than a transient blip.
				stopped = true;
				setStatus('polling');
				return;
			}
			setStatus('reconnecting');
			schedule(backoffDelayMs(attempt));
		};
	};

	void open();

	return {
		close() {
			closed = true;
			if (timer) clearTimeout(timer);
			timer = null;
			const dying = socket;
			socket = null;
			if (dying) {
				dying.onopen = null;
				dying.onmessage = null;
				dying.onerror = null;
				dying.onclose = null;
				try {
					dying.close(1000, 'client closed');
				} catch {
					// The browser can reject close() while still connecting.
				}
			}
			status = 'idle';
			publishRealtime(key, 'idle');
		},
		status: () => status,
	};
}
