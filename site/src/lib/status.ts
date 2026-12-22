/**
 * Pure display logic for workspace/job statuses and API error presentation.
 *
 * The server derives workspace status from the spec-05 transition x job-status
 * table (`crates/libredev-server/src/workspaces/mod.rs convert_workspace_status`)
 * and sends it as `WorkspaceView.status`; the frontend never recomputes it, it
 * only maps the wire string to presentation.
 */

import { ApiError } from './api/client';
import type { WorkspaceStatus } from './api/types.gen';

/** Tone buckets paired with the `ld-status--*` classes in tokens.css. */
export type StatusTone = 'running' | 'starting' | 'stopped' | 'failed' | 'deleting' | 'neutral';

/**
 * Map a workspace status wire string onto the existing `ld-status--` tones.
 * Statuses without a dedicated class fold into the nearest tone: in-flight
 * transitions pulse (`starting`), post-terminal quiet states read `stopped`,
 * and ended-without-success states read `failed`.
 */
export const WORKSPACE_STATUS_TONES: Record<WorkspaceStatus, StatusTone> = {
	pending: 'starting',
	starting: 'starting',
	running: 'running',
	stopping: 'deleting',
	stopped: 'stopped',
	deleting: 'deleting',
	deleted: 'stopped',
	failed: 'failed',
	canceling: 'starting',
	canceled: 'failed',
	unknown: 'neutral',
};

/** Job statuses the spec-05 active guard treats as in flight (`Active()`). */
const ACTIVE_JOB_STATUSES: readonly string[] = ['pending', 'running', 'canceling'];

/** Job statuses that end the log stream (spec-05 terminal set). */
const TERMINAL_JOB_STATUSES: readonly string[] = ['succeeded', 'canceled', 'failed'];

/** Workspace statuses where a build is in flight (drives list polling). */
const ACTIVE_WORKSPACE_STATUSES: readonly string[] = [
	'pending',
	'starting',
	'stopping',
	'canceling',
	'deleting',
];

function toneClass(tone: StatusTone): string {
	if (tone === 'neutral') return 'text-content-muted';
	return `ld-status--${tone}`;
}

/** Chip classes for a workspace status string (unknown strings read neutral). */
export function statusChipClass(status: string): string {
	const tone = WORKSPACE_STATUS_TONES[status as WorkspaceStatus] ?? 'neutral';
	return toneClass(tone);
}

/** True while the workspace's latest build is still moving (spec 05). */
export function isWorkspaceStatusActive(status: string): boolean {
	return ACTIVE_WORKSPACE_STATUSES.includes(status);
}

/** True while a provisioner job can still emit logs. */
export function isJobActive(status: string): boolean {
	return ACTIVE_JOB_STATUSES.includes(status);
}

/** True once a provisioner job terminalized and its log stream closes. */
export function isJobTerminal(status: string): boolean {
	return TERMINAL_JOB_STATUSES.includes(status);
}

export interface ErrorPresentation {
	/** `unavailable` renders the honest control-plane-not-mounted/starting copy. */
	kind: 'unavailable' | 'notFound' | 'error';
	title: string;
	description: string;
}

export const CONTROL_PLANE_TITLE = 'Control plane not yet available';
export const CONTROL_PLANE_DESCRIPTION =
	'This data is served by server modules that arrive with the boot assembly. No data was fabricated.';

/**
 * Present an API failure honestly.
 *
 * - HTTP 503 (`UNAVAILABLE`) or an unreachable server: the control plane is
 *   not serving this deployment's database yet.
 * - HTTP 404 on a list endpoint: the domain router is not mounted, because a
 *   mounted list route answers 200 even when empty (unmatched API paths fall
 *   through to the fixed spec-17 404 envelope in `router.rs api_fallback`).
 * - HTTP 404 elsewhere: the resource itself is missing or hidden.
 * - Everything else: surface the server message.
 *
 * @param error The thrown value from a query or mutation.
 * @param listEndpoint Whether the failing request was a collection route.
 */
export function errorPresentation(error: unknown, listEndpoint = false): ErrorPresentation {
	if (!(error instanceof ApiError)) {
		const message = error instanceof Error ? error.message : 'The request failed.';
		return { kind: 'error', title: 'Could not load data', description: message };
	}
	if (error.status === 0 || error.status === 503 || error.code === 'UNAVAILABLE') {
		return {
			kind: 'unavailable',
			title: CONTROL_PLANE_TITLE,
			description: error.detail ?? CONTROL_PLANE_DESCRIPTION,
		};
	}
	if (error.status === 404) {
		if (listEndpoint) {
			return {
				kind: 'unavailable',
				title: CONTROL_PLANE_TITLE,
				description: CONTROL_PLANE_DESCRIPTION,
			};
		}
		return {
			kind: 'notFound',
			title: 'Not found',
			description: error.message,
		};
	}
	return { kind: 'error', title: 'Request failed', description: error.message };
}

/** True when the failure means "this API surface is not served yet". */
export function isControlPlaneUnavailable(error: unknown, listEndpoint = false): boolean {
	return errorPresentation(error, listEndpoint).kind === 'unavailable';
}

/** True for the spec-05 active-build guard rejection the enqueue routes send. */
export function isActiveBuildConflict(error: unknown): boolean {
	return error instanceof ApiError && error.status === 409;
}

/** Format a millisecond duration for read-only TTL display; null when unset. */
export function formatDurationMs(ms: number | null | undefined): string | null {
	if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return null;
	const units: [number, string][] = [
		[24 * 60 * 60 * 1000, 'day'],
		[60 * 60 * 1000, 'hour'],
		[60 * 1000, 'minute'],
	];
	const parts: string[] = [];
	let remaining = ms;
	for (const [size, label] of units) {
		const count = Math.floor(remaining / size);
		if (count > 0) {
			parts.push(`${count} ${label}${count === 1 ? '' : 's'}`);
			remaining -= count * size;
		}
	}
	if (parts.length === 0) return `${Math.round(ms / 1000)} seconds`;
	return parts.slice(0, 2).join(' ');
}
