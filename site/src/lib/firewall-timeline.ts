/**
 * Pure state for the network-decision timeline: cursor paging reducers plus
 * the display helpers the timeline component renders through. Kept free of
 * Svelte and of `$app/*` imports so both the page (through `$state`) and the
 * unit tests drive the exact same reducer path.
 *
 * The cursor is the server-assigned arrival sequence: pages load in
 * ascending `sequence_number` order and `next_sequence_number` is replayed as
 * the next request's `after`. Loads only ever move forward — a page that
 * rewinds the cursor is refused (the trail must not duplicate or re-render
 * stale rows behind a refresh race).
 */

import type { DecisionPage, FirewallAction, NetworkDecision } from './api/firewall';

/** Page size the timeline requests (the server caps at 1000). */
export const TIMELINE_PAGE_SIZE = 200;
/** Rendered-row cap: past this the timeline stops appending and says so. */
export const MAX_TIMELINE_ROWS = 2000;

export type TimelineFilter = FirewallAction | null;

export interface TimelineState {
	rows: NetworkDecision[];
	/** Server sequence cursor; replays verbatim as the next `after`. */
	cursor: number;
	/** A page request is in flight. */
	loading: boolean;
	/** Nothing has ever loaded successfully (drives the skeleton state). */
	pending: boolean;
	/** The last load failed; `rows` may still hold earlier pages. */
	error: Error | null;
	/** The last page was full, so more newer rows may exist. */
	hasMore: boolean;
	/** The row cap was hit; appends stopped while more rows may exist. */
	truncated: boolean;
}

export function initialTimeline(): TimelineState {
	return {
		rows: [],
		cursor: 0,
		loading: false,
		pending: true,
		error: null,
		hasMore: true,
		truncated: false,
	};
}

/** Clear everything (organization or filter changed): back to page one. */
export function resetTimeline(): TimelineState {
	return initialTimeline();
}

/** Mark a page request as in flight. Callers guard on `state.loading`. */
export function beginLoad(state: TimelineState): TimelineState {
	return { ...state, loading: true };
}

/** Fold one fetched page into the state, advancing the cursor. */
export function applyPage(
	state: TimelineState,
	page: DecisionPage,
	pageSize: number
): TimelineState {
	const seen = new Set(state.rows.map((row) => row.id));
	const fresh = page.decisions.filter((row) => !seen.has(row.id));
	// A rewound cursor means a stale response landed after a reset; dropping
	// the page is the only honest move (appending would corrupt the order).
	if (page.next_sequence_number < state.cursor) {
		return { ...state, loading: false };
	}
	const rows = state.rows.concat(fresh);
	const truncated = rows.length >= MAX_TIMELINE_ROWS;
	return {
		rows: truncated ? rows.slice(0, MAX_TIMELINE_ROWS) : rows,
		cursor: page.next_sequence_number,
		loading: false,
		pending: false,
		error: null,
		hasMore: !truncated && page.decisions.length === pageSize,
		truncated,
	};
}

/** Record a failed load, keeping already-rendered rows visible. */
export function applyFailure(state: TimelineState, error: Error): TimelineState {
	return { ...state, loading: false, pending: false, error };
}

/** Whether another `loadMore` may fetch (also the Load-more button rule). */
export function canLoadMore(state: TimelineState): boolean {
	return !state.loading && state.hasMore && !state.truncated;
}

/** Allow/deny tallies over the loaded window (labelled as such in the UI). */
export function summarize(rows: NetworkDecision[]): { allowed: number; denied: number } {
	let allowed = 0;
	for (const row of rows) if (row.action === 'allow') allowed += 1;
	return { allowed, denied: rows.length - allowed };
}

/** Parse a `?decision=` value; anything but allow/deny means no filter. */
export function parseDecisionFilter(raw: string | null | undefined): TimelineFilter {
	return raw === 'allow' || raw === 'deny' ? raw : null;
}

/**
 * Belt-and-braces redaction for display: the ingestion path strips URL
 * credentials before storage, but a row that predates that rule (or a
 * hand-edited database) must still never render `user:pass@` in the browser.
 * The last `@` before the path delimits userinfo, matching RFC 3986.
 */
export function redactDestination(destination: string): string {
	const schemeEnd = destination.indexOf('://');
	if (schemeEnd === -1) return destination;
	const rest = destination.slice(schemeEnd + 3);
	const authorityEnd = rest.search(/[/?#]/);
	const authority = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd);
	const at = authority.lastIndexOf('@');
	if (at === -1) return destination;
	const remainder = authorityEnd === -1 ? '' : rest.slice(authorityEnd);
	return `${destination.slice(0, schemeEnd + 3)}${authority.slice(at + 1)}${remainder}`;
}

/** Human rule attribution: the matched rule id, or the default-action note. */
export function ruleLabel(row: NetworkDecision): string {
	return row.matched_rule ?? `default ${row.action}`;
}

/** One-line policy context: `v3 · enforced · default deny`. */
export function policySummary(policy: {
	enabled: boolean;
	default_action: FirewallAction;
	version: number;
}): string {
	if (policy.version === 0) return 'no policy published — enforcement is off';
	return `v${policy.version} · ${policy.enabled ? 'enforced' : 'disabled'} · default ${policy.default_action}`;
}

/**
 * RBAC honesty for the trail's error copy: the organization endpoint 403s
 * non-members (never an empty-list oracle), while members always get at
 * least their own rows. So a 403 means "not a member of this organization",
 * and a short owner-scoped list is a scope narrowing, not a bug.
 */
export function trailPermissionNotice(error: unknown): string | null {
	const status = (error as { status?: number } | null)?.status;
	if (status === 403) {
		return 'You are not a member of this organization, so its decision trail is not readable. Ask for organization membership, or audit_log/read for the organization-wide view.';
	}
	if (status === 404) {
		return 'That organization does not exist or was deleted.';
	}
	return null;
}
