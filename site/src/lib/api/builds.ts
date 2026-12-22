/**
 * Workspace build API. Field-for-field against the delivered server module
 * `crates/libredev-server/src/builds/{mod.rs,store.rs,enqueue.rs}`, which the
 * boot assembly mounts at:
 *
 *   POST /workspaces/{workspaceId}/builds   (201, BuildView; 409 active guard)
 *   GET  /workspaces/{workspaceId}/builds   (BuildView[], newest first, uncursored)
 *   GET  /builds/{buildId}                  (BuildView)
 *   GET  /builds/{buildId}/logs             (SSE: JobLog frames, final terminal event)
 *
 * Wire contract notes (spec 16 section 2.1): snake_case JSON; optional fields
 * are omitted, not null, when the server marks them `skip_serializing_if`.
 * The delivered `BuildView` embeds only the stable `JobView` subset and does
 * NOT yet carry `resources`, `initiator` (UserRef), `matched_provisioners`, or
 * `daily_cost_credits`; the resources fan-out is a deferred separate endpoint.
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
 * One workspace build (`builds/store.rs BuildView`). `resources` is absent on
 * the delivered DTO; the field is typed optional so the resource table lights
 * up when the fan-out endpoint lands without touching call sites.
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
	/** Daily cost in milliseconds of runtime, not credits. */
	daily_cost_ms: number;
	deadline?: string;
	max_deadline?: string;
	created_at: string;
	updated_at: string;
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
	rich_parameter_values?: BuildParameter[];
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

/** `GET /builds/{id}`. */
export function getBuild(buildId: string): Promise<BuildView> {
	return api<BuildView>(`/builds/${encodeURIComponent(buildId)}`);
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

export function buildLogsUrl(buildId: string): string {
	return `${API_BASE}/builds/${encodeURIComponent(buildId)}/logs`;
}

export interface BuildLogStreamHandlers {
	/** One provisioner log line, in ascending id order. */
	onLog(log: JobLog): void;
	/** Called exactly once with the terminal job status; the stream is done. */
	onTerminal(status: string): void;
	/** Transport or envelope failure (including the spec-17 error envelope). */
	onError(error: unknown): void;
}

export interface BuildLogStreamHandle {
	/** Abort the stream; safe to call more than once and after completion. */
	close(): void;
}

type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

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
	options: { fetch?: FetchLike; signal?: AbortSignal } = {}
): BuildLogStreamHandle {
	const doFetch = options.fetch ?? globalThis.fetch;
	const controller = new AbortController();
	let closed = false;

	const abort = () => controller.abort();
	options.signal?.addEventListener('abort', abort);

	void (async () => {
		try {
			const response = await doFetch(buildLogsUrl(buildId), {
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
						handlers.onLog(JSON.parse(frame.data) as JobLog);
					} catch {
						// A frame that is not JobLog JSON is skipped, not fatal.
					}
				}
			}
			if (!closed) handlers.onTerminal('unknown');
		} catch (error) {
			if (!closed && (error as Error)?.name !== 'AbortError') handlers.onError(error);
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
