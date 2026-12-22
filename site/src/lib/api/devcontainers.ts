/**
 * Devcontainer control-plane API (spec 38 section 18). Wire types are declared
 * by hand here until wave 3 regenerates `types.gen.ts`: the spec pins the
 * `Devcontainer` DTO as hand-added and never gen:sdk'd in a lane, and
 * `types.gen.ts` is frozen meanwhile. Route map, mounted under /api/v1:
 *
 *   GET    /agents/{agent}/devcontainers                ({ devcontainers: Devcontainer[] })
 *   GET    /agents/{agent}/devcontainers/watch          (SSE; event `devcontainer` = full row)
 *   POST   /agents/{agent}/devcontainers/{id}/recreate  (200, Devcontainer, status `starting`)
 *   DELETE /agents/{agent}/devcontainers/{id}           (204)
 *   WS     /agents/{agent}/terminal?...&container=&container_user=
 *          (spec 09 route shape unchanged; the two container params are
 *           spec 38 section 10, the DC-TERM wire format, and the PTY init
 *           frame gains `user?` server/agent-side)
 *
 * Wire-contract notes (pinned against spec 38, cross-checked against the
 * delivered server module `crates/libredev-server/src/devcontainers/mod.rs`):
 * - `{agent}` is the parent agent id. Children of a parent are listed only
 *   through this route: the agent list response gains nothing, children
 *   already appear as agent rows with `parent_id`, and the web client filters
 *   to roots by default and reaches the child panel through this route
 *   (section 18).
 * - Permissions (section 13): list and watch require `read` on the parent
 *   agent; recreate and delete require `update` on the workspace, so a caller
 *   who can read but not update sees rows with the buttons refused `403`.
 *   With the feature enabled but the Docker daemon unreachable, every
 *   management action fails `503` with code `LDC01` and the socket path in
 *   `detail` (section 12); a terminal `container` value that resolves to no
 *   child of this parent is `404` `LDC20` (section 10).
 * - `status` tracks the container, not the child agent connection (section
 *   12): "container running, agent disconnected" is a representable and
 *   expected state, and the child agent's own connection status lives on its
 *   agent row (children are ordinary agents).
 * - `recreate` is the in-place rebuild (section 8): not a provisioner job,
 *   the child identity, name, and log sources survive, and the response is
 *   the updated row in status `starting`.
 * - `delete` stops first (control-plane drain, stop, remove, then row
 *   deletion; section 3 deletion ordering) and answers `204`. It remains the
 *   manual escape hatch while the daemon is down: the row goes and the
 *   container is reaped later (section 16 recovery invariants).
 * - These four operations are the whole HTTP surface spec 38 names (section
 *   18 inventory: listAgentDevcontainers, watchAgentDevcontainers,
 *   recreateDevcontainer, deleteDevcontainer). A child has no stop/start
 *   route; the stop build orchestrates child shutdown (section 2), and
 *   workspace Stop is the user-facing equivalent.
 * - snake_case JSON (spec 16). Spec 16 omits absent optional fields; the
 *   delivered DTO annotates them `serde(default)`, so the wire may carry
 *   `null` instead of the omission. The types below accept both, and every
 *   consumer null-guards.
 */

import { api } from './client';
import { openEventStream, type StreamHandle, type StreamStatus } from './stream';

/**
 * `Devcontainer` DTO, field-for-field against spec 38 section 18:
 * `{ id, workspace_id, parent_agent_id, agent_id, name, workspace_folder,
 *    config_path, image, image_digest?, container_id?, status, error, dirty,
 *    forward_ports: number[], cpu_limit_milli?, memory_limit_mb?,
 *    created_at, updated_at }`.
 */
export interface Devcontainer {
	id: string;
	workspace_id: string;
	parent_agent_id: string;
	/** The child agent row this container hosts (children are agents). */
	agent_id: string;
	/** Child agent name, unique within the workspace (spec 38 section 2). */
	name: string;
	/** Absolute path of the project folder inside the parent container. */
	workspace_folder: string;
	/** Where the server reads `devcontainer.json` from (archive API). */
	config_path: string;
	image: string;
	/** Resolved digest recorded at pull; audit truth of what ran (section 6). */
	image_digest?: string | null;
	/** Docker container id; absent until the first create succeeds. */
	container_id?: string | null;
	status: DevcontainerStatus;
	/** Error tail explaining a terminal state; empty string when healthy. */
	error: string;
	/**
	 * Rebuild-needed signal. The UI outdated indicator is `dirty ||
	 * (config_hash changed)` (section 6); the DTO exposes only `dirty`, so
	 * that is all the client can show, and it is never an upstream probe.
	 */
	dirty: boolean;
	/** `forwardPorts` from the config: advertised candidates, a hint never a grant (section 11). */
	forward_ports: number[];
	cpu_limit_milli?: number | null;
	memory_limit_mb?: number | null;
	created_at: string;
	updated_at: string;
}

/**
 * `DevcontainerStatus`, the spec-16 section 4 set pulled back into scope
 * unchanged by spec 38 section 1; the migration CHECK constraint pins the
 * same six values (section 5).
 */
export const DEVCONTAINER_STATUSES = [
	'starting',
	'running',
	'stopping',
	'stopped',
	'deleting',
	'error',
] as const;
export type DevcontainerStatus = (typeof DEVCONTAINER_STATUSES)[number];
export type DevcontainerStatusView = DevcontainerStatus | 'unknown';

/** Map an open wire string onto the closed spec-16 vocabulary; unknowns stay unknown. */
export function devcontainerStatus(status: string): DevcontainerStatusView {
	return (DEVCONTAINER_STATUSES as readonly string[]).includes(status)
		? (status as DevcontainerStatusView)
		: 'unknown';
}

/** Short human labels for the container status chip. */
export const DEVCONTAINER_STATUS_LABELS: Record<DevcontainerStatusView, string> = {
	starting: 'Starting',
	running: 'Running',
	stopping: 'Stopping',
	stopped: 'Stopped',
	deleting: 'Deleting',
	error: 'Error',
	unknown: 'Unknown',
};

/** Container statuses where the controller is still moving (drives polling). */
const IN_FLIGHT_STATUSES: readonly string[] = ['starting', 'stopping', 'deleting'];

/** True while a container transition may still land (spec 38 section 12). */
export function isDevcontainerStatusInFlight(status: string): boolean {
	return IN_FLIGHT_STATUSES.includes(status);
}

// ---------------------------------------------------------------------------
// DC-TERM wire format (spec 38 section 10 + section 18 route row)
// ---------------------------------------------------------------------------

/** Query param naming the exec-target container on the agent terminal route. */
export const TERMINAL_CONTAINER_PARAM = 'container';

/** Query param requesting a user switch inside the child container. */
export const TERMINAL_CONTAINER_USER_PARAM = 'container_user';

/**
 * `container_user` validation pattern, mirrored from the server so a bad
 * value surfaces as a launch error instead of a failed socket: the route
 * answers `400 VALIDATION_FAILED` for anything outside it (section 10 item
 * 4). Enforcement server-side is the child agent's uid-0 switch; a refusal
 * arrives as `LDC21`.
 */
export const CONTAINER_USER_PATTERN = /^[a-z0-9._-]{1,32}$/;

// ---------------------------------------------------------------------------
// Verbs
// ---------------------------------------------------------------------------

/**
 * `GET /agents/{agent}/devcontainers`: children of one parent agent,
 * container view. An empty list is the legitimate answer for a
 * non-devcontainer-backed workspace (section 2: devcontainer-backed means the
 * latest successful build contains `libredev_devcontainer resources`).
 */
export async function listAgentDevcontainers(agentId: string): Promise<Devcontainer[]> {
	const body = await api<{ devcontainers: Devcontainer[] }>(
		`/agents/${encodeURIComponent(agentId)}/devcontainers`
	);
	return body?.devcontainers ?? [];
}

/** SSE event name carrying a full `Devcontainer` row (section 18 watch row). */
export const DEVCONTAINER_WATCH_EVENT = 'devcontainer';

export interface DevcontainerWatchHandlers {
	/** Every `devcontainer` event carries the complete row. */
	onDevcontainer: (row: Devcontainer) => void;
	/** Aggregated transport honesty from `openEventStream` (`polling` means the list endpoint is authoritative again). */
	onStatus?: (status: StreamStatus) => void;
}

export interface DevcontainerWatchOptions {
	/** Override fetch in tests; production callers leave it unset. */
	fetch?: typeof globalThis.fetch;
}

/**
 * `GET /agents/{agent}/devcontainers/watch`: resilient SSE watch (spec 21
 * conventions; spec 38 replaces the reference's WS watch with SSE). Frames
 * named other than `devcontainer` and rows that do not parse are skipped;
 * a `resync` hint or unmounted route falls back to polling inside
 * `openEventStream`, so the list query's refetch interval stays honest.
 */
export function watchAgentDevcontainers(
	agentId: string,
	handlers: DevcontainerWatchHandlers,
	options: DevcontainerWatchOptions = {}
): StreamHandle {
	return openEventStream({
		path: `/agents/${encodeURIComponent(agentId)}/devcontainers/watch`,
		// Full-row frames are snapshots, not wake-only cursors; a reload
		// refetches the list, so the cursor needs no sessionStorage survival.
		persistCursor: false,
		fetchImpl: options.fetch,
		onFrame: (frame) => {
			if (frame.event !== DEVCONTAINER_WATCH_EVENT) return;
			try {
				handlers.onDevcontainer(JSON.parse(frame.data) as Devcontainer);
			} catch {
				// A frame that is not Devcontainer JSON is skipped, not fatal.
			}
		},
		onStatus: handlers.onStatus,
	});
}

/**
 * `POST /agents/{agent}/devcontainers/{id}/recreate` (in-place rebuild,
 * section 8): answers the updated row in status `starting`. Needs `update`
 * on the workspace; `503` `LDC01` while the daemon is unreachable.
 */
export function recreateDevcontainer(agentId: string, id: string): Promise<Devcontainer> {
	return api<Devcontainer>(
		`/agents/${encodeURIComponent(agentId)}/devcontainers/${encodeURIComponent(id)}/recreate`,
		{ method: 'POST' }
	);
}

/**
 * `DELETE /agents/{agent}/devcontainers/{id}` (204): stop-first removal of
 * the container and the row (section 3 ordering). Needs `update` on the
 * workspace.
 */
export function deleteDevcontainer(agentId: string, id: string): Promise<void> {
	return api<void>(
		`/agents/${encodeURIComponent(agentId)}/devcontainers/${encodeURIComponent(id)}`,
		{ method: 'DELETE' }
	);
}
