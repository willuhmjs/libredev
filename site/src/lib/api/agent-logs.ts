/**
 * Agent startup/shutdown log reads (`GET /agents/{agent}/startup-logs`).
 *
 * Server module: `crates/libredev-server/src/agents/startup_logs.rs`. The
 * route exposes the agent API's script-output ingestion (startup scripts,
 * init stage, shutdown logs) with `workspace/read` RBAC. Contract notes:
 * - response is a plain array ordered oldest first; page with `after`
 *   (log id cursor) and `limit`;
 * - `source_id` reports the agent's first registered log source for every
 *   row because the storage table does not key rows by source;
 * - the server masks `NAME=value` assignments whose name looks secret, so
 *   plaintext secret echoes never reach the browser;
 * - rows are UNLOGGED best-effort output: an empty list right after a
 *   server restart is expected, not an error.
 */

import { api } from './client';

export type AgentLogLevel = 'trace' | 'debug' | 'info' | 'warn' | 'error';

export interface AgentStartupLog {
	id: number;
	created_at: string;
	output: string;
	level: AgentLogLevel;
	source_id: string;
}

export interface StartupLogOptions {
	/** Only return rows with an id greater than this cursor. */
	after?: number;
	limit?: number;
}

/** One page of the agent's startup/shutdown script output. */
export async function fetchAgentStartupLogs(
	agentId: string,
	options: StartupLogOptions = {}
): Promise<AgentStartupLog[]> {
	const params = new URLSearchParams();
	if (options.after !== undefined) params.set('after', String(options.after));
	if (options.limit !== undefined) params.set('limit', String(options.limit));
	const query = params.toString();
	return api<AgentStartupLog[]>(`/agents/${agentId}/startup-logs${query ? `?${query}` : ''}`);
}
