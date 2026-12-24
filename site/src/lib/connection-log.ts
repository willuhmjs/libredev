/**
 * Pure state for the connection-log page: cursor paging reducers plus the
 * display helpers the page renders through. Kept free of Svelte and of
 * `$app/*` imports so both the page (through `$state`) and the unit tests
 * drive the exact same reducer path — the same discipline as
 * `firewall-timeline.ts`, with an opaque string cursor instead of a
 * numeric sequence.
 */

import type {
	ConnectionLogEntry,
	ConnectionLogPage,
	ConnectionMethod,
	ConnectionStatus,
} from './api/connection-log';

/** Page size the page requests (the server caps at 200). */
export const CONNECTION_PAGE_SIZE = 50;
/** Rendered-row cap: past this appending stops and the page says so. */
export const MAX_CONNECTION_ROWS = 2000;

/** The five connect kinds the table records, in server vocabulary order. */
export const CONNECTION_METHODS: readonly ConnectionMethod[] = [
	'ssh',
	'reconnecting_pty',
	'workspace_app',
	'port_forwarding',
	'tunnel',
];

/** Display labels: `reconnecting_pty` is the browser terminal/IDE attach. */
export const METHOD_LABELS: Record<ConnectionMethod, string> = {
	ssh: 'SSH',
	reconnecting_pty: 'Terminal / IDE',
	workspace_app: 'Workspace app',
	port_forwarding: 'Port forward',
	tunnel: 'Tunnel',
};

export interface ConnectionPageFilters {
	method: ConnectionMethod | null;
	status: ConnectionStatus | null;
	username: string | null;
}

export interface ConnectionPagerState {
	rows: ConnectionLogEntry[];
	/** Opaque server cursor; replays verbatim as the next `after`. */
	cursor: string | null;
	/** A page request is in flight. */
	loading: boolean;
	/** Nothing has ever loaded successfully (drives the skeleton state). */
	pending: boolean;
	/** The last load failed; `rows` may still hold earlier pages. */
	error: Error | null;
	/** The server offered a cursor after the last page. */
	hasMore: boolean;
	/** The row cap was hit; appends stopped while more rows may exist. */
	truncated: boolean;
	/** Pre-cursor total from the server (capped at `totalCap`). */
	total: number;
	/** The server's count cap (`count_cap`), for honest "1 of N" copy. */
	totalCap: number;
}

export function initialPager(): ConnectionPagerState {
	return {
		rows: [],
		cursor: null,
		loading: false,
		pending: true,
		error: null,
		hasMore: true,
		truncated: false,
		total: 0,
		totalCap: MAX_CONNECTION_ROWS,
	};
}

/** Clear everything (filter changed): back to page one. */
export function resetPager(): ConnectionPagerState {
	return initialPager();
}

/** Mark a page request as in flight. Callers guard on `state.loading`. */
export function beginLoad(state: ConnectionPagerState): ConnectionPagerState {
	return { ...state, loading: true };
}

/**
 * Fold one fetched page into the state. Rows are deduped by id (a refresh
 * race can redeliver the boundary row); `hasMore` follows the server's
 * cursor, not a full-page heuristic, because the keyset page is exactly as
 * complete as its cursor.
 */
export function applyPage(
	state: ConnectionPagerState,
	page: ConnectionLogPage
): ConnectionPagerState {
	const seen = new Set(state.rows.map((row) => row.id));
	const fresh = page.items.filter((row) => !seen.has(row.id));
	const rows = state.rows.concat(fresh);
	const truncated = rows.length >= MAX_CONNECTION_ROWS;
	return {
		rows: truncated ? rows.slice(0, MAX_CONNECTION_ROWS) : rows,
		cursor: truncated ? state.cursor : page.next_cursor,
		loading: false,
		pending: false,
		error: null,
		hasMore: !truncated && page.next_cursor !== null,
		truncated,
		total: page.total,
		totalCap: page.count_cap,
	};
}

/** Record a failed load, keeping already-rendered rows visible. */
export function applyFailure(state: ConnectionPagerState, error: Error): ConnectionPagerState {
	return { ...state, loading: false, pending: false, error };
}

/** Whether another load-more may fetch (also the Load-more button rule). */
export function canLoadMore(state: ConnectionPagerState): boolean {
	return !state.loading && state.hasMore && !state.truncated;
}

/** Parse a `?method=` value; anything outside the CHECK vocabulary is no filter. */
export function parseMethodFilter(raw: string | null | undefined): ConnectionMethod | null {
	return (CONNECTION_METHODS as readonly string[]).includes(raw ?? '')
		? (raw as ConnectionMethod)
		: null;
}

/** Parse a `?status=` value; anything but the two states means no filter. */
export function parseStatusFilter(raw: string | null | undefined): ConnectionStatus | null {
	return raw === 'ongoing' || raw === 'completed' ? raw : null;
}

/** Parse a username deep link; blank means no filter. */
export function parseUserFilter(raw: string | null | undefined): string | null {
	const text = raw?.trim() ?? '';
	return text === '' ? null : text;
}

/** Whether a row is still connected. */
export function isOngoing(row: ConnectionLogEntry): boolean {
	return row.disconnect_time === null;
}

/**
 * Session length between connect and disconnect ("ongoing" while open).
 * Renders minutes under an hour and `h m` beyond; unparsable stamps render
 * as an em dash rather than NaN.
 */
export function formatSessionLength(row: ConnectionLogEntry, now: number): string {
	const start = Date.parse(row.connect_time);
	if (Number.isNaN(start)) return '—';
	if (row.disconnect_time === null) {
		const end = Number.isNaN(now) ? start : now;
		return `ongoing (${formatSpan(Math.max(0, end - start))})`;
	}
	const end = Date.parse(row.disconnect_time);
	if (Number.isNaN(end)) return '—';
	return formatSpan(Math.max(0, end - start));
}

function formatSpan(millis: number): string {
	const seconds = Math.floor(millis / 1000);
	if (seconds < 60) return `${seconds}s`;
	const minutes = Math.floor(seconds / 60);
	if (minutes < 60) return `${minutes}m`;
	const hours = Math.floor(minutes / 60);
	return `${hours}h ${minutes % 60}m`;
}

/** Byte totals as a compact down/up pair; `—` when neither direction ran. */
export function formatTransfer(rx: number | null, tx: number | null): string {
	if (rx === null && tx === null) return '—';
	return `↓ ${formatBytes(rx ?? 0)} ↑ ${formatBytes(tx ?? 0)}`;
}

function formatBytes(bytes: number): string {
	if (bytes < 1024) return `${bytes} B`;
	const units = ['KiB', 'MiB', 'GiB', 'TiB'];
	let value = bytes / 1024;
	let unit = units[0];
	for (const next of units.slice(1)) {
		if (value < 1024) break;
		value = value / 1024;
		unit = next;
	}
	return `${value.toFixed(1)} ${unit}`;
}

/**
 * Belt-and-braces display redaction (the server projection already
 * strips URL credentials before storage, but a hand-edited database must
 * still never render `user:pass@` in the browser). The last `@` before the
 * path delimits userinfo, matching RFC 3986.
 */
export function redactCredentials(text: string): string {
	const schemeEnd = text.indexOf('://');
	if (schemeEnd === -1) return text;
	const rest = text.slice(schemeEnd + 3);
	const authorityEnd = rest.search(/[/?#]/);
	const authority = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd);
	const at = authority.lastIndexOf('@');
	if (at === -1) return text;
	return `${text.slice(0, schemeEnd + 3)}${authority.slice(at + 1)}${rest.slice(authority.length)}`;
}
