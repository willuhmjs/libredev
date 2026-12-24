/**
 * Typed reads for the Agent Firewall session drill-down.
 *
 * These routes intentionally live in a separate module from `firewall.ts`:
 * the session surface is additive and can evolve without changing the
 * organization/agent decision-feed client. The server returns the session
 * fields flattened into one object, plus link metadata that is present only
 * when the caller also has workspace read access.
 */

import { api } from './client';
import type { DecisionPage, FirewallAction, NetworkSession } from './firewall';

/** One session and the workspace/agent display facts authorized for the caller. */
export interface NetworkSessionDetail extends NetworkSession {
	agent_name: string | null;
	workspace_name: string | null;
	workspace_owner: string | null;
	/** False means the ids are visible but workspace/agent links are not. */
	can_read_workspace: boolean;
}

export interface SessionLogQuery {
	/** Exclusive server-sequence lower bound. */
	after?: number;
	/** Exclusive server-sequence upper bound. */
	before?: number;
	limit?: number;
	decision?: FirewallAction;
}

export const SESSION_LOG_PAGE_SIZE = 200;
export const MAX_SESSION_LOG_PAGE = 1000;

function sessionPath(organizationId: string, sessionId: string): string {
	return `/organizations/${encodeURIComponent(organizationId)}/network/sessions/${encodeURIComponent(sessionId)}`;
}

/** Read one session in the caller's owner/auditor scope (404 hides other ids). */
export function getNetworkSession(
	organizationId: string,
	sessionId: string
): Promise<NetworkSessionDetail> {
	return api<NetworkSessionDetail>(sessionPath(organizationId, sessionId));
}

/**
 * Read one session's decisions in ascending server-sequence order.
 * `after` and `before` are exclusive bounds; `next_sequence_number` resumes
 * the next ascending page when supplied as `after`.
 */
export function fetchNetworkSessionLogs(
	organizationId: string,
	sessionId: string,
	query: SessionLogQuery = {}
): Promise<DecisionPage> {
	const params = new URLSearchParams();
	if (query.after !== undefined) params.set('after', String(query.after));
	if (query.before !== undefined) params.set('before', String(query.before));
	if (query.limit !== undefined) params.set('limit', String(query.limit));
	if (query.decision) params.set('decision', query.decision);
	const text = params.toString();
	return api<DecisionPage>(
		`${sessionPath(organizationId, sessionId)}/logs${text ? `?${text}` : ''}`
	);
}
