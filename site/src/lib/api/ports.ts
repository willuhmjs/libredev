/**
 * Workspace Ports API. Backed by the delivered server modules
 * `crates/libredev-server/src/portforward.rs` and `ports_stream.rs`, mounted at:
 *
 *   GET /agents/{agent}/listening-ports        (ListeningPortsReport)
 *   GET /agents/{agent}/listening-ports/watch  (SSE full-snapshot events)
 *
 * Wire contract (pinned against the handler's `ListeningPortsResponse`):
 * snake_case JSON; `ports` are the TCP ports the agent's own scanner saw
 * LISTENing on loopback/unspecified addresses (deduped, sorted, >= 9). The
 * answer is honest by construction: an agent that never reported reads as
 * `ports: []` with `collected_at: null` and `stale: false` — that is *no
 * data*, not a claim that nothing is listening. `stale: true` means the
 * last report is older than the server's staleness window. UDP does not
 * exist anywhere on this surface. Reads require workspace `connect` (as
 * strict as forwarding), so a 403 here is the same denial the terminal and
 * SSH surfaces answer.
 *
 * Port sharing is a separate surface with its own wire contract: the
 * workspace port-share routes below (`GET|POST /workspaces/{ws}/port-shares`
 * and `DELETE /workspaces/{ws}/port-shares/{agent}/{port}`, mounted in
 * `crates/libredev-server/src/apps/mod.rs`). The mutation is POST (an
 * insert-or-replace over the agent/port triple), not PUT. Unlike the
 * snake_case rule everywhere else, the port-share VIEW is camelCase
 * (`workspaceId`, `agentName`, `shareLevel`) — `store::PortShareView` is
 * `rename_all = "camelCase"` and `tests/apps_crud_pg.rs` pins those exact
 * keys. This module preserves that current contract verbatim; normalizing
 * it would be an atomic server+client contract migration, not a client
 * preference. The POST *request* is snake_case (`agent_name`, `share_level`)
 * because the server decoder is `deny_unknown_fields` snake_case.
 * Delegable levels are authenticated/organization/public — `owner` is
 * rejected (a share only delegates access the caller already controls) —
 * and every level must fit the template's `max_port_sharing_level` cap.
 * `protocol` accepts `http`/`https` (absent means `http`); that is the
 * share's app-route protocol label, unrelated to the TCP-only listening
 * scanner above.
 */

import { api } from './client';
import { openEventStream, type ResyncReason, type StreamHandle, type StreamStatus } from './stream';
import type { AppSharingLevel, ResyncHint } from './types.gen';

/** `GET /agents/{agent}/listening-ports` body. */
export interface ListeningPortsReport {
	agent_id: string;
	/** Always `"tcp"`: the scanner and the forward transport are TCP-only. */
	protocol: 'tcp';
	/** Deduplicated, sorted listener ports; empty means nothing observed. */
	ports: number[];
	/** When the agent's scanner produced this snapshot; null = never reported. */
	collected_at: string | null;
	/** True when the snapshot is older than the server's staleness window. */
	stale: boolean;
}

/** `GET /agents/{agent}/listening-ports`: the agent's last scan result. */
export function getListeningPorts(agentId: string): Promise<ListeningPortsReport> {
	return api<ListeningPortsReport>(`/agents/${encodeURIComponent(agentId)}/listening-ports`);
}

/** SSE event name carrying a complete listening-port snapshot. */
export const LISTENING_PORTS_WATCH_EVENT = 'listening-ports';

export interface ListeningPortsWatchHandlers {
	/** A valid full snapshot for the requested agent. */
	onReport: (report: ListeningPortsReport) => void;
	/** Transport state; `polling` means the JSON endpoint is authoritative. */
	onStatus?: (status: StreamStatus) => void;
	/** Ask the query layer to refresh after a terminal server resync. */
	onResync?: (reason: ResyncReason, hint: ResyncHint) => void;
}

export interface ListeningPortsWatchOptions {
	/** Test seam; production uses the cookie-aware global fetch. */
	fetch?: typeof globalThis.fetch;
}

/**
 * Parse and validate one watch payload. A frame for another agent, malformed
 * JSON, or a non-TCP/invalid port list is ignored rather than replacing the
 * last honest snapshot with fabricated data.
 */
export function parseListeningPortsWatchReport(
	data: string,
	agentId: string
): ListeningPortsReport | null {
	try {
		const value = JSON.parse(data) as Partial<ListeningPortsReport>;
		if (
			value.agent_id !== agentId ||
			value.protocol !== 'tcp' ||
			!Array.isArray(value.ports) ||
			!value.ports.every(
				(port) => Number.isInteger(port) && Number(port) >= 9 && Number(port) <= 65_535
			) ||
			(value.collected_at !== null && typeof value.collected_at !== 'string') ||
			typeof value.stale !== 'boolean'
		) {
			return null;
		}
		return value as ListeningPortsReport;
	} catch {
		return null;
	}
}

/**
 * `GET /agents/{agent}/listening-ports/watch`: resilient SSE with cookie
 * credentials and `Last-Event-ID` reconnects from `openEventStream`. The
 * server replays the current full snapshot on every connection; the JSON
 * query remains the fallback when the route is absent or refuses the stream.
 */
export function watchListeningPorts(
	agentId: string,
	handlers: ListeningPortsWatchHandlers,
	options: ListeningPortsWatchOptions = {}
): StreamHandle {
	return openEventStream({
		path: `/agents/${encodeURIComponent(agentId)}/listening-ports/watch`,
		// The initial JSON read is the reload baseline. The in-memory cursor is
		// still used for reconnects, but no cross-reload cursor is needed.
		persistCursor: false,
		fetchImpl: options.fetch,
		onFrame: (frame) => {
			if (frame.event !== LISTENING_PORTS_WATCH_EVENT) return;
			const report = parseListeningPortsWatchReport(frame.data, agentId);
			if (report) handlers.onReport(report);
		},
		onStatus: handlers.onStatus,
		onResync: handlers.onResync,
	});
}

/**
 * Who may reach a shared port, as the port-share view reports it. `owner`
 * can only arrive as storage data (the POST route refuses to write it);
 * `unknown` is the tolerant fallback for values newer than this build.
 */
export type PortShareWireLevel = AppSharingLevel;

/** The levels the POST route admits as delegable choices. */
export const DELEGABLE_PORT_SHARE_LEVELS = ['authenticated', 'organization', 'public'] as const;

/** A level the create/update control may submit. */
export type DelegablePortShareLevel = (typeof DELEGABLE_PORT_SHARE_LEVELS)[number];

/** Share app-route protocol; the server stores `http` when omitted. */
export type PortShareProtocol = 'http' | 'https';

/**
 * One port share as all three routes answer it. Keys are camelCase on the
 * wire, pinned by `store::PortShareView` and `tests/apps_crud_pg.rs`; see
 * the module doc before anyone is tempted to snake_case them.
 */
export interface PortShare {
	workspaceId: string;
	agentName: string;
	port: number;
	shareLevel: PortShareWireLevel;
	protocol: string;
}

/**
 * `POST /workspaces/{ws}/port-shares` body: snake_case with exactly these
 * keys (`deny_unknown_fields` on the server). Omitted `protocol` means
 * `http`; a second POST over the same agent/port replaces level+protocol.
 */
export interface PortShareInput {
	agent_name: string;
	port: number;
	share_level: DelegablePortShareLevel;
	protocol?: PortShareProtocol;
}

/** Stable key for one share inside a workspace's list. */
export function portShareKey(agentName: string, port: number): string {
	return `${agentName}/${port}`;
}

/** The share for one agent/port triple, or undefined when not shared. */
export function findPortShare(
	shares: readonly PortShare[] | undefined,
	agentName: string,
	port: number
): PortShare | undefined {
	return shares?.find((share) => share.agentName === agentName && share.port === port);
}

/**
 * `GET /workspaces/{ws}/port-shares`: every current share, ordered by agent
 * name and port. Reads need workspace `read`; an unshared workspace is `[]`.
 */
export function listPortShares(
	workspaceId: string,
	fetch?: typeof globalThis.fetch
): Promise<PortShare[]> {
	return api<PortShare[]>(`/workspaces/${encodeURIComponent(workspaceId)}/port-shares`, {
		method: 'GET',
		fetch,
	});
}

/**
 * `POST /workspaces/{ws}/port-shares`: create or replace one share, answered
 * `201` with the stored row. The server rejects ports outside 9-65535, the
 * non-delegable `owner` level, levels beyond the template cap, foreign
 * agents, and non-`http`/`https` protocols — all as `400` validation
 * envelopes; writes need workspace `update`.
 */
export function upsertPortShare(
	workspaceId: string,
	input: PortShareInput,
	fetch?: typeof globalThis.fetch
): Promise<PortShare> {
	return api<PortShare>(`/workspaces/${encodeURIComponent(workspaceId)}/port-shares`, {
		method: 'POST',
		body: input,
		fetch,
	});
}

/**
 * `DELETE /workspaces/{ws}/port-shares/{agent}/{port}`: revoke one share,
 * answered with the revoked row; a share that is already gone answers `404`.
 */
export function deletePortShare(
	workspaceId: string,
	agentName: string,
	port: number,
	fetch?: typeof globalThis.fetch
): Promise<PortShare> {
	const path = `/workspaces/${encodeURIComponent(workspaceId)}/port-shares/${encodeURIComponent(
		agentName
	)}/${port}`;
	return api<PortShare>(path, { method: 'DELETE', fetch });
}
