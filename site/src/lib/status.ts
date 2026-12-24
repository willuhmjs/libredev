/**
 * Pure display logic for workspace/job statuses and API error presentation.
 *
 * The server derives workspace status from the spec-05 transition x job-status
 * table (`crates/libredev-server/src/workspaces/mod.rs convert_workspace_status`)
 * and sends it as `WorkspaceView.status`; the frontend never recomputes it, it
 * only maps the wire string to presentation.
 */

import { ApiError } from './api/client';
import type { BuildView } from './api/builds';
import type { WorkspaceAgent, WorkspaceStatus } from './api/types.gen';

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

/**
 * True only when this agent is a usable terminal target. This mirrors the
 * server's agent health rollup: ready lifecycle plus a live connection.
 */
export function isTerminalTargetReady(
	workspaceStatus: string | null | undefined,
	agent: Pick<WorkspaceAgent, 'status' | 'lifecycle_state'> | null | undefined
): boolean {
	return (
		workspaceStatus === 'running' &&
		agent?.lifecycle_state === 'ready' &&
		agent.status === 'connected'
	);
}

/** True while a provisioner job can still emit logs. */
export function isJobActive(status: string): boolean {
	return ACTIVE_JOB_STATUSES.includes(status);
}

/** True once a provisioner job terminalized and its log stream closes. */
export function isJobTerminal(status: string): boolean {
	return TERMINAL_JOB_STATUSES.includes(status);
}

// ---------------------------------------------------------------------------
// Workspace health rollup (surface-only; never fabricated).
//
// There is no stored health column anywhere in the delivered API. The only
// real facts are the derived workspace status and the agents projected onto
// the latest build (`latest_build.resources[].agents`, each carrying the
// server's per-agent rollup). Anything missing from that data reads
// `unknown`, never `healthy`.
// ---------------------------------------------------------------------------

export type WorkspaceHealthState =
	'healthy' | 'unhealthy' | 'transitioning' | 'stopped' | 'unknown';

export interface WorkspaceHealthView {
	state: WorkspaceHealthState;
	/** Human explanation derived from the same facts, never invented. */
	reason: string;
	/** Agents behind a non-healthy verdict (empty unless data-backed). */
	failingAgentIds: string[];
}

/** Lifecycle states that mean an agent ended in failure. */
const AGENT_FAILURE_LIFECYCLES: readonly string[] = [
	'start_error',
	'start_timeout',
	'shutdown_error',
	'shutdown_timeout',
];

/** Workspace statuses where a build is still moving the machine. */
const TRANSITIONING_WORKSPACE_STATUSES: readonly string[] = [
	'pending',
	'starting',
	'stopping',
	'deleting',
	'canceling',
];

/** Wire statuses where the workspace is settled and not serving. */
const STOPPED_WORKSPACE_STATUSES: readonly string[] = ['stopped', 'deleted'];

type HealthAgent = Pick<WorkspaceAgent, 'id' | 'name' | 'status' | 'lifecycle_state'> & {
	health?: { healthy: boolean; reason?: string };
};

/**
 * The server's agent health rollup mirrored for display: the projected
 * `health.healthy` flag when served, otherwise (older payloads) the same
 * rule the server applies — ready lifecycle plus a live connection.
 */
export function isAgentHealthy(agent: HealthAgent | null | undefined): boolean {
	if (!agent) return false;
	if (typeof agent.health?.healthy === 'boolean') return agent.health.healthy;
	return agent.lifecycle_state === 'ready' && agent.status === 'connected';
}

/**
 * Derive workspace health from real build data only. Rules, in order:
 * a failed/canceled latest build is unhealthy; in-flight transitions and
 * stopped workspaces make no health claim beyond their state; a running
 * workspace is healthy only when its projected agents are all healthy,
 * unhealthy when a projected agent failed, and honestly `unknown` while
 * the projection is absent or still coming up.
 */
export function workspaceHealthView(
	status: string | null | undefined,
	latestBuild: Pick<BuildView, 'resources'> | null | undefined
): WorkspaceHealthView {
	if (status === 'failed') {
		return { state: 'unhealthy', reason: 'The latest build failed.', failingAgentIds: [] };
	}
	if (status === 'canceled') {
		return {
			state: 'unhealthy',
			reason: 'The latest build was canceled before it completed.',
			failingAgentIds: [],
		};
	}
	if (status && TRANSITIONING_WORKSPACE_STATUSES.includes(status)) {
		return {
			state: 'transitioning',
			reason: `A build is in flight (${status}); health settles when it completes.`,
			failingAgentIds: [],
		};
	}
	if (status && STOPPED_WORKSPACE_STATUSES.includes(status)) {
		return {
			state: 'stopped',
			reason: 'The workspace is not running; there is nothing to be healthy.',
			failingAgentIds: [],
		};
	}
	if (status !== 'running') {
		return {
			state: 'unknown',
			reason: 'No workspace status was served; health cannot be claimed.',
			failingAgentIds: [],
		};
	}
	const resources = latestBuild?.resources;
	if (latestBuild === null || latestBuild === undefined || resources === undefined) {
		return {
			state: 'unknown',
			reason: 'Running, but the latest build has not projected its agents yet.',
			failingAgentIds: [],
		};
	}
	const agents = resources.flatMap((resource) => resource.agents ?? []) as HealthAgent[];
	if (agents.length === 0) {
		return {
			state: 'unknown',
			reason: 'Running, but the latest build projected no agents; nothing proves health.',
			failingAgentIds: [],
		};
	}
	if (agents.every((agent) => isAgentHealthy(agent))) {
		return { state: 'healthy', reason: 'All agents are ready and connected.', failingAgentIds: [] };
	}
	const failed = agents.filter(
		(agent) => !isAgentHealthy(agent) && AGENT_FAILURE_LIFECYCLES.includes(agent.lifecycle_state)
	);
	if (failed.length > 0) {
		return {
			state: 'unhealthy',
			reason: failed
				.map((agent) => agent.health?.reason || `agent ${agent.name} ${agent.lifecycle_state}`)
				.join('; '),
			failingAgentIds: failed.map((agent) => agent.id),
		};
	}
	return {
		state: 'transitioning',
		reason: 'Running, but at least one agent is still starting or not connected yet.',
		failingAgentIds: [],
	};
}

/** Chip classes for a health state (mirrors the status tones). */
export function healthChipClass(state: WorkspaceHealthState): string {
	switch (state) {
		case 'healthy':
			return toneClass('running');
		case 'unhealthy':
			return toneClass('failed');
		case 'transitioning':
			return toneClass('starting');
		case 'stopped':
			return toneClass('stopped');
		default:
			return toneClass('neutral');
	}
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
