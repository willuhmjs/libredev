/**
 * Workspace build API. Field-for-field against the delivered server module
 * `crates/libredev-server/src/builds/{mod.rs,store.rs,enqueue.rs}`, which the
 * boot assembly mounts at:
 *
 *   POST /workspaces/{workspaceId}/builds   (201, BuildView; 409 active guard)
 *   GET  /workspaces/{workspaceId}/builds   (BuildView[], newest first, uncursored)
 *   GET  /builds/{buildId}                  (BuildView)
 *   GET  /builds/{buildId}/parameters       (BuildParameter[], redacted)
 *   GET  /builds/{buildId}/logs             (SSE: JobLog frames, final terminal event)
 *
 * Wire contract notes (spec 16 section 2.1): snake_case JSON; optional fields
 * are omitted, not null, when the server marks them `skip_serializing_if`.
 * `BuildView` embeds the stable `JobView` subset. `GET /builds/{id}` also
 * projects `resources` and their agents; list and mutation views may omit them.
 * `daily_cost_credits` is generic credits/day and null for unknown/legacy costs.
 */

import { API_BASE, ApiError, api } from './client';
import type {
	BuildReason,
	BuildTransition,
	BuildParameter,
	JsonValue,
	JobStatus,
	Resource,
	WorkspaceStatus,
} from './types.gen';

/** Job summary embedded in a build (`builds/store.rs JobView`). */
export interface JobView {
	id: string;
	status: JobStatus;
	/** Present only when non-empty server-side. */
	error?: string;
	/** Present only when non-empty server-side; open SCREAMING_SNAKE string. */
	error_code?: string;
	created_at: string;
	started_at: string | null;
	completed_at: string | null;
	canceled_at: string | null;
}

/**
 * One workspace build (`builds/store.rs BuildView`). `resources` is populated
 * by `GET /builds/{id}` and omitted from bare list and mutation views.
 */
export interface BuildView {
	id: string;
	workspace_id: string;
	workspace_name: string;
	template_version_id: string;
	template_version_name: string;
	build_number: number;
	transition: BuildTransition;
	reason: BuildReason;
	/** Raw user id; the UserRef display join is deferred server-side. */
	initiator_id: string;
	job: JobView;
	/** Derived (transition x job status) workspace status, spec 05. */
	status: WorkspaceStatus;
	/** Generic whole credits/day; null means unknown or legacy, not zero. */
	daily_cost_credits: number | null;
	/** Deprecated quota-v1 uptime milliseconds; null for new credit-only rows. */
	daily_cost_ms: number | null;
	deadline?: string;
	max_deadline?: string;
	created_at: string;
	updated_at: string;
	/** True when the build projected `libredev_external_agent` resources. */
	has_external_agent?: boolean;
	resources?: Resource[];
}

/**
 * `POST /workspaces/{id}/builds` body (`libredev-types builds.rs
 * CreateBuildRequest`). The server denies unknown fields; only the
 * `transition` key is required.
 */
export interface CreateBuildRequest {
	transition: 'start' | 'stop' | 'delete';
	template_version_id?: string;
	/** Explicit overrides; omitted/empty inherits on follow-up builds. */
	rich_parameter_values?: BuildParameter[];
	/** Optional classic-variable overrides; individual entries win. */
	variable_values?: Record<string, string>;
	preset_id?: string;
	dry_run?: boolean;
	/** Custom prior provisioner state, standard base64. */
	state?: string;
	/** Delete without provisioning; only valid with transition delete. */
	orphan?: boolean;
}

/** `POST /workspaces/{id}/builds` (201). 409 while a build is active. */
export function createBuild(workspaceId: string, request: CreateBuildRequest): Promise<BuildView> {
	return api<BuildView>(`/workspaces/${encodeURIComponent(workspaceId)}/builds`, {
		method: 'POST',
		body: request,
	});
}

/** `GET /workspaces/{id}/builds`: plain newest-first array, no cursor. */
export function listBuilds(workspaceId: string): Promise<BuildView[]> {
	return api<BuildView[]>(`/workspaces/${encodeURIComponent(workspaceId)}/builds`);
}

/** `GET /builds/{id}`, including projected resources and agents when available. */
export function getBuild(buildId: string): Promise<BuildView> {
	return api<BuildView>(`/builds/${encodeURIComponent(buildId)}`);
}

/**
 * `GET /builds/{id}/parameters`: the build's durable rich inputs. The route
 * applies build/workspace authorization and replaces sensitive values with
 * `<redacted>`; callers must not turn that marker into an override.
 */
export function getBuildParameters(buildId: string): Promise<BuildParameter[]> {
	return api<BuildParameter[]>(`/builds/${encodeURIComponent(buildId)}/parameters`);
}

/** `POST /builds/{id}/cancel`; requires workspace update/cancel RBAC. */
export function cancelBuild(
	buildId: string,
	expectStatus?: 'pending' | 'running'
): Promise<BuildView> {
	const query = expectStatus ? `?expect_status=${encodeURIComponent(expectStatus)}` : '';
	return api<BuildView>(`/builds/${encodeURIComponent(buildId)}/cancel${query}`, {
		method: 'POST',
	});
}

/** Walk a workspace's builds (one array) for a build number. */
export async function findWorkspaceBuild(
	workspaceId: string,
	buildNumber: number
): Promise<BuildView> {
	const builds = await listBuilds(workspaceId);
	const found = builds.find((build) => build.build_number === buildNumber);
	if (!found) {
		throw new ApiError(404, {
			message: 'Build not found or not accessible',
			code: 'NOT_FOUND',
		});
	}
	return found;
}

/** Greatest build number strictly below `buildNumber`, or null. */
export function findPreviousBuild<T extends Pick<BuildView, 'build_number'>>(
	builds: readonly T[],
	buildNumber: number
): T | null {
	let previous: T | null = null;
	for (const build of builds) {
		if (
			build.build_number < buildNumber &&
			(!previous || build.build_number > previous.build_number)
		) {
			previous = build;
		}
	}
	return previous;
}

export async function findPreviousWorkspaceBuild(
	workspaceId: string,
	buildNumber: number
): Promise<BuildView | null> {
	const builds = await listBuilds(workspaceId);
	return findPreviousBuild(builds, buildNumber);
}

// ---------------------------------------------------------------------------
// Build logs (SSE)
// ---------------------------------------------------------------------------

/** One provisioner log line (`libredev-types jobs.rs JobLog`). */
export interface JobLog {
	id: number;
	created_at: string;
	source: 'provisioner_daemon' | 'provisioner' | 'unknown';
	level: 'trace' | 'debug' | 'info' | 'warn' | 'error' | 'unknown';
	stage: string;
	output: string;
}

/**
 * Documented final SSE event name (`builds/mod.rs logs_response`): after the
 * log pump drains, exactly one `event: terminal` with
 * `{"status": "<terminal job status>"}` ends the response.
 */
export const BUILD_LOG_TERMINAL_EVENT = 'terminal';

export interface SseFrame {
	/** Event name; `message` for unnamed data frames. */
	event: string;
	/** Joined `data:` lines (single `\n` separators). */
	data: string;
}

/**
 * Incremental SSE frame parser for the build-logs stream. Feed it the raw
 * text accumulated so far; it returns the complete frames (separated by blank
 * lines) and the trailing partial frame to keep for the next chunk. Comment
 * lines (the server's `ping` keep-alives) and unknown fields are ignored per
 * the SSE spec.
 */
export function parseSseFrames(buffer: string): { frames: SseFrame[]; rest: string } {
	const normalized = buffer.replaceAll('\r\n', '\n');
	const boundary = normalized.lastIndexOf('\n\n');
	if (boundary === -1) return { frames: [], rest: normalized };
	const complete = normalized.slice(0, boundary);
	const rest = normalized.slice(boundary + 2);
	const frames: SseFrame[] = [];
	for (const block of complete.split('\n\n')) {
		if (!block.trim()) continue;
		let event = 'message';
		const dataLines: string[] = [];
		for (const line of block.split('\n')) {
			if (!line || line.startsWith(':')) continue;
			const colon = line.indexOf(':');
			const field = colon === -1 ? line : line.slice(0, colon);
			let value = colon === -1 ? '' : line.slice(colon + 1);
			if (value.startsWith(' ')) value = value.slice(1);
			if (field === 'event') event = value;
			else if (field === 'data') dataLines.push(value);
		}
		if (dataLines.length > 0) frames.push({ event, data: dataLines.join('\n') });
	}
	return { frames, rest };
}

/** Parse the terminal event payload; null for anything not `{status: string}`. */
export function parseTerminalEventData(data: string): { status: string } | null {
	try {
		const parsed = JSON.parse(data) as JsonValue;
		if (
			typeof parsed === 'object' &&
			parsed !== null &&
			!Array.isArray(parsed) &&
			typeof parsed.status === 'string'
		) {
			return { status: parsed.status };
		}
		return null;
	} catch {
		return null;
	}
}

export function buildLogsUrl(buildId: string, after = 0): string {
	const cursor = after > 0 ? `?after=${Math.floor(after)}` : '';
	return `${API_BASE}/builds/${encodeURIComponent(buildId)}/logs${cursor}`;
}

/** One non-following log page for CLI/polling consumers. */
export function getBuildLogs(buildId: string, after = 0): Promise<JobLog[]> {
	return api<JobLog[]>(
		`/builds/${encodeURIComponent(buildId)}/logs?follow=false&after=${Math.floor(after)}`
	);
}

export interface BuildLogStreamHandlers {
	/** One provisioner log line, in ascending id order. */
	onLog(log: JobLog): void;
	/** Called exactly once with the terminal job status; the stream is done. */
	onTerminal(status: string): void;
	/** Transport or envelope failure (including the spec-17 error envelope). */
	onError(error: unknown): void;
	/** A reconnect is pending; cursor is the next resume position. */
	onReconnect?(error: unknown, cursor: number): void;
}

export interface BuildLogStreamHandle {
	/** Abort the stream; safe to call more than once and after completion. */
	close(): void;
}

type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface LogStreamOptions {
	fetch?: FetchLike;
	signal?: AbortSignal;
	/** Resume strictly after this log id. */
	after?: number;
	/** Reconnect transport failures and continue from the last delivered id. */
	reconnect?: boolean;
	reconnectDelayMs?: number;
	sleep?: (ms: number) => Promise<void>;
}

/**
 * Tail `GET /builds/{id}/logs` over fetch-stream SSE (the site has no
 * EventSource usage yet, and fetch keeps cookie credentials plus the spec-17
 * error-envelope handling identical to the JSON client). The route reads the
 * session cookie only, so no CSRF header is needed. The stream is closed
 * locally as soon as the documented terminal event arrives.
 */
export function streamBuildLogs(
	buildId: string,
	handlers: BuildLogStreamHandlers,
	options: LogStreamOptions = {}
): BuildLogStreamHandle {
	return streamLogsFromUrl((after) => buildLogsUrl(buildId, after), handlers, options);
}

/** Stream any job-log endpoint with id-based reconnect/resume behavior. */
export function streamLogsFromUrl(
	urlForCursor: (after: number) => string,
	handlers: BuildLogStreamHandlers,
	options: LogStreamOptions = {}
): BuildLogStreamHandle {
	const doFetch = options.fetch ?? globalThis.fetch;
	const controller = new AbortController();
	const reconnect = options.reconnect ?? false;
	const reconnectDelayMs = options.reconnectDelayMs ?? 1_000;
	const sleep =
		options.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
	let cursor = Math.max(0, Math.floor(options.after ?? 0));
	let closed = false;

	const abort = () => controller.abort();
	options.signal?.addEventListener('abort', abort);

	void (async () => {
		try {
			while (!closed) {
				try {
					const response = await doFetch(urlForCursor(cursor), {
						method: 'GET',
						credentials: 'include',
						headers: { Accept: 'text/event-stream' },
						signal: controller.signal,
					});
					if (!response.ok) {
						let body: { message?: string; code?: string; detail?: string } = {
							message: response.statusText,
						};
						try {
							body = (await response.json()) as typeof body;
						} catch {
							// Non-JSON error body keeps the statusText fallback.
						}
						throw new ApiError(response.status, {
							message: body.message ?? `Log stream failed with status ${response.status}`,
							detail: body.detail,
							code: body.code,
						});
					}
					if (!response.body) throw new ApiError(0, { message: 'Log stream has no body' });

					const reader = response.body.getReader();
					const decoder = new TextDecoder();
					let buffer = '';
					while (!closed) {
						const { done, value } = await reader.read();
						if (done) break;
						buffer += decoder.decode(value, { stream: true });
						const { frames, rest } = parseSseFrames(buffer);
						buffer = rest;
						for (const frame of frames) {
							if (frame.event === BUILD_LOG_TERMINAL_EVENT) {
								const terminal = parseTerminalEventData(frame.data);
								closed = true;
								handlers.onTerminal(terminal?.status ?? 'unknown');
								reader.cancel().catch(() => undefined);
								return;
							}
							try {
								const log = JSON.parse(frame.data) as JobLog;
								if (Number.isFinite(log.id)) {
									if (log.id <= cursor) continue;
									cursor = log.id;
								}
								handlers.onLog(log);
							} catch {
								// A frame that is not JobLog JSON is skipped, not fatal.
							}
						}
					}
					if (closed) return;
					if (!reconnect) {
						handlers.onTerminal('unknown');
						return;
					}
					handlers.onReconnect?.(new Error('Log stream ended before a terminal event'), cursor);
				} catch (error) {
					if (closed || (error as Error)?.name === 'AbortError') return;
					const permanent = error instanceof ApiError && error.status >= 400 && error.status < 500;
					if (!reconnect || permanent) {
						handlers.onError(error);
						return;
					}
					handlers.onReconnect?.(error, cursor);
				}
				if (!closed && reconnect) await sleep(reconnectDelayMs);
			}
		} finally {
			options.signal?.removeEventListener('abort', abort);
		}
	})();

	return {
		close() {
			closed = true;
			abort();
		},
	};
}
