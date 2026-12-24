/**
 * Connection-log reads: every SSH, terminal/IDE (reconnecting PTY),
 * workspace-app, port-forward, and tunnel session recorded by the server.
 *
 * Server module: `crates/libredev-server/src/connectionlog/`. Contract
 * notes:
 * - `GET /connectionlog` is the only surface. Plain organization members
 *   receive only rows whose attributed `user_id` is themselves; unknown
 *   end users (`user_id: null`) are auditor/site-scope-only and are never
 *   substituted with `workspace_owner`. `audit_log/read` widens to every
 *   row of the holder's organizations; the deployment owner reads
 *   site-wide. Narrowing to a foreign organization is a 403, never an
 *   empty list.
 * - Paging is an opaque keyset cursor: `next_cursor` replays verbatim as
 *   the next `after`; `total` is the pre-cursor count capped at `count_cap`.
 * - Filters arrive either as the `q` `key:value` grammar (keys equal the
 *   direct parameter names; `username:me` / `workspace_owner:me` resolve
 *   to the caller) or as direct parameters, which win over `q`.
 * - `user_agent`, `disconnect_reason`, and `destination` are
 *   server-redacted of URL credentials before they reach the wire;
 *   destinations are capped at 256 bytes, and the display helpers keep a
 *   belt-and-braces pass anyway.
 */

import { api } from './client';

/** The table's CHECK vocabulary — one value per connect kind. */
export type ConnectionMethod =
	'ssh' | 'reconnecting_pty' | 'workspace_app' | 'port_forwarding' | 'tunnel';

export type ConnectionStatus = 'ongoing' | 'completed';

/** One projected connection row. Names are nullable because rows outlive
 * the workspace, user, and agent rows they reference. A null `user_id` is
 * an unknown end user, not a workspace-owner fallback. */
export interface ConnectionLogEntry {
	id: string;
	connect_time: string;
	disconnect_time: string | null;
	disconnect_reason: string | null;
	organization_id: string;
	organization_name: string | null;
	workspace_id: string;
	workspace_name: string | null;
	workspace_owner: string | null;
	agent_id: string | null;
	agent_name: string | null;
	user_id: string | null;
	username: string | null;
	email: string | null;
	method: ConnectionMethod;
	/** Server-redacted, 256-byte-capped agent destination; absent on legacy
	 * rows. */
	destination?: string | null;
	ip: string | null;
	user_agent: string | null;
	/** Exit code (ssh/pty) or HTTP status (app/forward/tunnel). */
	code: number | null;
	rx_bytes: number | null;
	tx_bytes: number | null;
	client_session_id: string | null;
}

/** One cursor page; `next_cursor` replays as the next `after`. */
export interface ConnectionLogPage {
	items: ConnectionLogEntry[];
	next_cursor: string | null;
	total: number;
	count_cap: number;
}

export interface ConnectionLogFilter {
	/** Raw `key:value` search string (the direct fields below cover it). */
	q?: string;
	limit?: number;
	after?: string;
	organization?: string;
	username?: string;
	workspace_owner?: string;
	workspace_id?: string;
	agent_id?: string;
	connection_id?: string;
	client_session_id?: string;
	method?: ConnectionMethod;
	status?: ConnectionStatus;
	connected_after?: string;
	connected_before?: string;
}

/** Server-side page cap for the connection-log surface. */
export const MAX_CONNECTION_PAGE = 200;

/** Build the query string; empty strings and undefined are dropped (the
 * server treats an absent filter as open, and `list`-style callers pass
 * untrimmed form values). */
export function connectionLogQuery(filter: ConnectionLogFilter): string {
	const params = new URLSearchParams();
	for (const [key, value] of Object.entries(filter)) {
		if (value === undefined || value === null) continue;
		const text = String(value).trim();
		if (text !== '') params.set(key, text);
	}
	const qs = params.toString();
	return qs ? `?${qs}` : '';
}

/**
 * One page of the connection log, newest first. Scope is enforced
 * server-side; a 403 means the organization narrowing left the caller's
 * reach.
 */
export function getConnectionLogs(filter: ConnectionLogFilter = {}): Promise<ConnectionLogPage> {
	return api<ConnectionLogPage>(`/connectionlog${connectionLogQuery(filter)}`);
}
