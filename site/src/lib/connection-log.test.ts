import { describe, expect, it } from 'vitest';
import type { ConnectionLogEntry, ConnectionLogPage } from './api/connection-log';
import {
	applyFailure,
	applyPage,
	beginLoad,
	canLoadMore,
	CONNECTION_METHODS,
	CONNECTION_PAGE_SIZE,
	formatSessionLength,
	formatTransfer,
	initialPager,
	isOngoing,
	MAX_CONNECTION_ROWS,
	METHOD_LABELS,
	parseMethodFilter,
	parseStatusFilter,
	parseUserFilter,
	redactCredentials,
	resetPager,
} from './connection-log';

function entry(overrides: Partial<ConnectionLogEntry> = {}): ConnectionLogEntry {
	return {
		id: `row-${Math.random().toString(16).slice(2)}`,
		connect_time: '2026-12-20T10:00:00Z',
		disconnect_time: '2026-12-20T10:30:00Z',
		disconnect_reason: 'clean exit',
		organization_id: 'org-1',
		organization_name: 'alpha',
		workspace_id: 'ws-1',
		workspace_name: 'ada-dev',
		workspace_owner: 'ada',
		agent_id: 'ag-1',
		agent_name: 'main',
		user_id: 'user-1',
		username: 'ada',
		email: 'ada@example.com',
		method: 'ssh',
		ip: '203.0.113.9',
		user_agent: 'libredev-cli/1.0',
		code: 0,
		rx_bytes: 1234,
		tx_bytes: 5678,
		client_session_id: 'session-1',
		...overrides,
	};
}

function page(items: ConnectionLogEntry[], next_cursor: string | null): ConnectionLogPage {
	return { items, next_cursor, total: items.length, count_cap: 2000 };
}

describe('connection pager cursor walk', () => {
	it('appends pages and replays the server cursor until it runs out', () => {
		let state = initialPager();
		expect(state.pending).toBe(true);
		expect(canLoadMore(state)).toBe(true);

		const first = [entry(), entry()];
		state = beginLoad(state);
		expect(state.loading).toBe(true);
		state = applyPage(state, page(first, 'cursor-2'));
		expect(state.rows).toHaveLength(2);
		expect(state.pending).toBe(false);
		expect(state.cursor).toBe('cursor-2');
		expect(state.hasMore).toBe(true);

		const second = [entry()];
		state = applyPage(state, page(second, null));
		expect(state.rows).toHaveLength(3);
		expect(state.cursor).toBeNull();
		expect(state.hasMore).toBe(false);
		expect(canLoadMore(state)).toBe(false);
		expect(state.total).toBe(1); // the last page's pre-cursor total wins
	});

	it('dedups boundary rows delivered by overlapping pages', () => {
		const shared = entry({ id: 'shared' });
		let state = applyPage(initialPager(), page([shared, entry()], 'cursor-2'));
		state = applyPage(state, page([shared, entry()], null));
		expect(state.rows.map((row) => row.id)).toContain('shared');
		expect(state.rows).toHaveLength(3);
	});

	it('keeps rendered rows visible when a later page fails', () => {
		let state = applyPage(initialPager(), page([entry()], 'cursor-2'));
		state = applyFailure(state, new Error('boom'));
		expect(state.error?.message).toBe('boom');
		expect(state.pending).toBe(false);
		expect(state.rows).toHaveLength(1);
		// A failure never opens the cursor: load-more stays honest.
		expect(state.cursor).toBe('cursor-2');
	});

	it('resets the walk when filters change', () => {
		let state = applyPage(initialPager(), page([entry()], 'cursor-2'));
		state = resetPager();
		expect(state.rows).toEqual([]);
		expect(state.cursor).toBeNull();
		expect(state.pending).toBe(true);
	});

	it('stops appending at the row cap and says so', () => {
		const many = Array.from({ length: MAX_CONNECTION_ROWS }, () => entry());
		const state = applyPage(initialPager(), page(many, 'cursor-2'));
		expect(state.truncated).toBe(true);
		expect(state.hasMore).toBe(false);
		expect(canLoadMore(state)).toBe(false);
	});

	it('surfaces the server count cap for honest totals copy', () => {
		const state = applyPage(initialPager(), {
			items: [entry()],
			next_cursor: null,
			total: 2000,
			count_cap: 2000,
		});
		expect(state.total).toBe(2000);
		expect(state.totalCap).toBe(2000);
	});

	it('keeps mixed attribution rows and page metadata stable across cursor pages', () => {
		const unknown = entry({
			id: 'unknown',
			user_id: null,
			username: null,
		});
		delete unknown.destination;
		const named = entry({ id: 'named', user_id: 'user-2', username: 'grace' });
		const deleted = entry({ id: 'deleted', user_id: 'user-3', username: null });
		let state = applyPage(initialPager(), {
			items: [unknown, named],
			next_cursor: 'cursor-2',
			total: 3,
			count_cap: 2000,
		});
		state = applyPage(state, {
			items: [deleted],
			next_cursor: null,
			total: 3,
			count_cap: 2000,
		});
		expect(state.rows.map((row) => row.id)).toEqual(['unknown', 'named', 'deleted']);
		expect(state.rows[0]).toMatchObject({ user_id: null, username: null });
		expect(state.rows[0]?.destination).toBeUndefined();
		expect(state.cursor).toBeNull();
		expect(state.hasMore).toBe(false);
		expect(state.total).toBe(3);
		expect(state.totalCap).toBe(2000);
	});
});

describe('filter parsers', () => {
	it('accepts only the server method vocabulary', () => {
		for (const method of CONNECTION_METHODS) {
			expect(parseMethodFilter(method)).toBe(method);
		}
		expect(parseMethodFilter('sftp')).toBeNull();
		expect(parseMethodFilter(null)).toBeNull();
		expect(parseMethodFilter(undefined)).toBeNull();
	});

	it('labels every recorded method, including the IDE terminal attach', () => {
		for (const method of CONNECTION_METHODS) {
			expect(METHOD_LABELS[method]).toBeTruthy();
		}
		// The table's `reconnecting_pty` is the terminal/IDE attach; the
		// label must not drift back to a raw vocabulary dump.
		expect(METHOD_LABELS.reconnecting_pty).toMatch(/terminal/i);
	});

	it('accepts only the two statuses and trims user deep links', () => {
		expect(parseStatusFilter('ongoing')).toBe('ongoing');
		expect(parseStatusFilter('completed')).toBe('completed');
		expect(parseStatusFilter('dangling')).toBeNull();
		expect(parseUserFilter(' ada ')).toBe('ada');
		expect(parseUserFilter('   ')).toBeNull();
	});

	it('keeps the requested page inside the server cap', () => {
		expect(CONNECTION_PAGE_SIZE).toBeLessThanOrEqual(200);
	});
});

describe('session display helpers', () => {
	it('tracks ongoing sessions and formats closed spans', () => {
		const now = Date.parse('2026-12-20T11:00:00Z');
		expect(formatSessionLength(entry({ disconnect_time: null }), now)).toBe('ongoing (1h 0m)');
		expect(formatSessionLength(entry(), now)).toBe('30m');
		expect(formatSessionLength(entry({ connect_time: 'garbage' }), now)).toBe('—');
		expect(formatSessionLength(entry({ disconnect_time: 'garbage' }), now)).toBe('—');
	});

	it('marks rows ongoing exactly when the server left disconnect_time null', () => {
		expect(isOngoing(entry({ disconnect_time: null }))).toBe(true);
		expect(isOngoing(entry())).toBe(false);
	});

	it('renders byte totals compactly and honestly', () => {
		expect(formatTransfer(null, null)).toBe('—');
		expect(formatTransfer(0, 0)).toBe('↓ 0 B ↑ 0 B');
		expect(formatTransfer(1234, 5678)).toBe('↓ 1.2 KiB ↑ 5.5 KiB');
		expect(formatTransfer(5 * 1024 * 1024, null)).toBe('↓ 5.0 MiB ↑ 0 B');
	});

	it('strips URL credentials even if the server projection was bypassed', () => {
		expect(redactCredentials('https://admin:hunter2@proxy.internal/agent')).toBe(
			'https://proxy.internal/agent'
		);
		expect(redactCredentials('plain close reason')).toBe('plain close reason');
		expect(redactCredentials('http://host:8080/p?token=keep-me')).toBe(
			'http://host:8080/p?token=keep-me'
		);
	});

	it('redacts an optional connection destination without changing plain destinations', () => {
		expect(redactCredentials('https://admin:hunter2@db.internal:5432/session')).toBe(
			'https://db.internal:5432/session'
		);
		expect(redactCredentials('db.internal:5432')).toBe('db.internal:5432');
	});
});
