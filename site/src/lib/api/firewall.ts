/**
 * Agent Firewall reads: versioned organization policy plus the
 * network-decision audit trail.
 *
 * Server module: `crates/libredev-server/src/firewall/`. Contract notes:
 * - `GET /organizations/{org}/firewall/policy` is gated by
 *   `agent_firewall/read`; organizations that never published answer
 *   `version: 0`, disabled, empty — there is no 404-when-unset case;
 * - decision reads come in two twins with one shape: the organization trail
 *   (`/organizations/{org}/network/decisions`, owner/auditor RBAC — plain
 *   members see only their own rows, `audit_log/read` widens to all) and the
 *   per-agent timeline (`/agents/{agent}/network-decisions`, workspace-read
 *   RBAC). Both page with the `after` server-sequence cursor and echo the
 *   resume point as `next_sequence_number`;
 * - destinations are redacted of URL credentials server-side before storage;
 *   denies carry no `matched_rule` (the deny fact is the finding);
 * - policy `PUT` publishes an immutable version; this client is read-only,
 *   publishing lives behind the policy editor surface.
 */

import { api } from './client';

export type FirewallAction = 'allow' | 'deny';
export type FirewallDirection = 'inbound' | 'outbound' | 'any';
export type FirewallProtocol = 'tcp' | 'udp' | 'any';

/** One stored rule of the live policy version (ids are server-minted). */
export interface FirewallRule {
	id: string;
	priority: number;
	action: FirewallAction;
	direction: FirewallDirection;
	protocol: FirewallProtocol;
	/** Destination CIDR; null matches every address. */
	network: string | null;
	port_min: number | null;
	port_max: number | null;
}

/** The live policy. `version: 0` means the organization never published. */
export interface FirewallPolicy {
	organization_id: string;
	enabled: boolean;
	default_action: FirewallAction;
	version: number;
	rules: FirewallRule[];
	updated_at: string | null;
}

/** One published (immutable) version's metadata; rules are not carried. */
export interface FirewallPolicyVersion {
	version: number;
	enabled: boolean;
	default_action: FirewallAction;
	created_by: string;
	created_at: string;
}

/** One agent-enforced verdict as persisted by the ingestion path. */
export interface NetworkDecision {
	/** Server-assigned arrival order; this is the read cursor value. */
	sequence_number: number;
	id: string;
	session_id: string;
	agent_id: string;
	workspace_id: string;
	organization_id: string;
	owner_id: string;
	/** The agent's own per-session counter (replay dedup key). */
	client_sequence_number: number;
	action: FirewallAction;
	protocol: string;
	direction: string;
	/** URL credentials are stripped server-side before storage. */
	destination: string;
	port: number | null;
	/** Present on allows only; null when the default action applied. */
	matched_rule: string | null;
	policy_version: number | null;
	captured_at: string;
}

/** One cursor page: `next_sequence_number` resumes as the next `after`. */
export interface DecisionPage {
	decisions: NetworkDecision[];
	next_sequence_number: number;
}

/** A lazily created agent network session. */
export interface NetworkSession {
	id: string;
	agent_id: string;
	workspace_id: string;
	organization_id: string;
	owner_id: string;
	confined_process_name: string;
	last_sequence_number: number;
	started_at: string;
	updated_at: string | null;
}

export interface DecisionPageQuery {
	after?: number;
	limit?: number;
	decision?: FirewallAction;
	agentId?: string;
}

export interface SessionListQuery {
	limit?: number;
	agentId?: string;
}

/** Server-side page cap for the decision surfaces. */
export const MAX_DECISION_PAGE = 1000;

function decisionQuery(query: DecisionPageQuery): string {
	const params = new URLSearchParams();
	if (query.after !== undefined) params.set('after', String(query.after));
	if (query.limit !== undefined) params.set('limit', String(query.limit));
	if (query.decision) params.set('decision', query.decision);
	if (query.agentId) params.set('agent_id', query.agentId);
	const text = params.toString();
	return text ? `?${text}` : '';
}

/** The live policy for the organization (403 without `agent_firewall/read`). */
export function getFirewallPolicy(organizationId: string): Promise<FirewallPolicy> {
	return api<FirewallPolicy>(`/organizations/${organizationId}/firewall/policy`);
}

/** Publish history, newest first. */
export function getFirewallPolicyVersions(
	organizationId: string,
	limit = 20
): Promise<FirewallPolicyVersion[]> {
	return api<FirewallPolicyVersion[]>(
		`/organizations/${organizationId}/firewall/policy/versions?limit=${limit}`
	);
}

/**
 * One page of the organization-wide trail in server-arrival order. Plain
 * organization members receive only their own rows; `audit_log/read` widens
 * the view; non-members are refused with 403 (never an empty-list oracle).
 */
export function fetchOrganizationDecisions(
	organizationId: string,
	query: DecisionPageQuery = {}
): Promise<DecisionPage> {
	return api<DecisionPage>(
		`/organizations/${organizationId}/network/decisions${decisionQuery(query)}`
	);
}

/** One agent's timeline, gated by workspace read over the agent's workspace. */
export function fetchAgentDecisions(
	agentId: string,
	query: DecisionPageQuery = {}
): Promise<DecisionPage> {
	return api<DecisionPage>(`/agents/${agentId}/network-decisions${decisionQuery(query)}`);
}

/** Firewall sessions in the organization, newest first (owner/auditor RBAC). */
export function listNetworkSessions(
	organizationId: string,
	query: SessionListQuery = {}
): Promise<NetworkSession[]> {
	const params = new URLSearchParams();
	if (query.agentId) params.set('agent_id', query.agentId);
	if (query.limit !== undefined) params.set('limit', String(query.limit));
	const text = params.toString();
	return api<NetworkSession[]>(
		`/organizations/${organizationId}/network/sessions${text ? `?${text}` : ''}`
	);
}
