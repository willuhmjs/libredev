/**
 * Agent CPU/memory resource-sample reads (`GET /agents/{agent}` →
 * `resource_stats`).
 *
 * Server module: `crates/libredev-server/src/agents/resource_stats.rs`,
 * projected only by the authorized agent-detail read
 * (`crates/libredev-server/src/agents/detail.rs`). There is deliberately no
 * dedicated resource-stats route: the reads ride the existing agent-detail
 * path, so workspace-read RBAC and the existence-hiding 404 are the same
 * gate as the agent itself. Contract notes:
 * - `current` is the newest stored sample; `null` is an honest "no samples
 *   inside the retention window", NEVER zero usage;
 * - `recent` is bounded by the server (window + row cap) and newest first;
 * - `retention_secs` is the server-declared retention horizon — render it,
 *   do not assume one;
 * - `null` from this function means the server predates the projection
 *   (payload without the key), which is a capability gap, not no-data.
 * Types mirror `libredev-types` `agents.rs` (`AgentResourceStats`); the
 * generated `types.gen.ts` surface lands with the surface owner's
 * regeneration, so this lane hand-types its own read slice.
 */

import { api } from './client';

export interface AgentResourceSample {
	/** Server clock of the stats report that carried the sample (ISO). */
	collected_at: string;
	/** Agent-measured global CPU utilization, percent. */
	cpu_percent: number;
	/** Agent-measured used memory in bytes. */
	memory_bytes: number;
}

export interface AgentResourceUsage {
	cpu_percent: number;
	memory_bytes: number;
	collected_at: string;
	/** Server-clock-derived age of the newest sample, in seconds. */
	age_seconds: number;
}

export interface AgentResourceStats {
	current: AgentResourceUsage | null;
	recent: AgentResourceSample[];
	/** Declared retention horizon in seconds (server-owned policy). */
	retention_secs: number;
}

/** Decode slice: the agent-detail payload's additive projection field. */
interface AgentDetailResourceSlice {
	resource_stats?: AgentResourceStats | null;
}

/**
 * Read one agent's current + bounded recent CPU/memory samples from
 * `GET /agents/{agent}`. Requires workspace `read`; unknown/foreign agents
 * reject 404 and grant-less callers 403 via `ApiError`. `null` means the
 * server does not project resource stats at all.
 */
export async function fetchAgentResourceStats(agentId: string): Promise<AgentResourceStats | null> {
	const detail = await api<AgentDetailResourceSlice>(`/agents/${encodeURIComponent(agentId)}`);
	return detail.resource_stats ?? null;
}
