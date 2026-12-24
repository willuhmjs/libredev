import { afterEach, describe, expect, it, vi } from 'vitest';
import { auditLogsQueryOptions } from './api/queries/directories';
import {
	AUDIT_ACTION_NAMES,
	AUDIT_FILTER_KEYS,
	formatAuditFilterQuery,
	parseAuditFilterQuery,
} from './audit-filter';

// queryOptions is an identity helper; stubbing the svelte-query package keeps
// the node-environment run free of `.svelte` files while exercising the real
// query factories from ./api/queries/directories (vi.mock is hoisted above
// imports).
vi.mock('@tanstack/svelte-query', () => ({
	queryOptions: <T>(options: T): T => options,
}));

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('audit filter query parsing (server q grammar)', () => {
	it('parses key:value and key=value terms', () => {
		const parsed = parseAuditFilterQuery('action:login username=ada');
		expect(parsed).toEqual({
			ok: true,
			terms: [
				{ key: 'action', value: 'login' },
				{ key: 'username', value: 'ada' },
			],
		});
	});

	it('parses quoted and escaped values with whitespace', () => {
		expect(parseAuditFilterQuery('resource_target:"build 7"')).toEqual({
			ok: true,
			terms: [{ key: 'resource_target', value: 'build 7' }],
		});
		expect(parseAuditFilterQuery('resource_target:build\\ 7')).toEqual({
			ok: true,
			terms: [{ key: 'resource_target', value: 'build 7' }],
		});
	});

	it('accepts every documented filter key', () => {
		for (const key of AUDIT_FILTER_KEYS) {
			const value =
				key === 'me'
					? 'true'
					: key === 'action'
						? 'login'
						: key === 'date_from' || key === 'date_to'
							? '2026-01-01T00:00:00Z'
							: 'x';
			expect(parseAuditFilterQuery(`${key}:${value}`).ok, key).toBe(true);
		}
	});

	it('rejects unknown filter keys instead of sending a doomed request', () => {
		const parsed = parseAuditFilterQuery('hostname:web01');
		expect(parsed).toEqual({
			ok: false,
			error: `Unknown filter “hostname”. Supported filters: ${AUDIT_FILTER_KEYS.join(', ')}.`,
		});
	});

	it('rejects terms without values (except the bare me filter)', () => {
		expect(parseAuditFilterQuery('action:').ok).toBe(false);
		expect(parseAuditFilterQuery('username').ok).toBe(false);
		expect(parseAuditFilterQuery('me')).toEqual({ ok: true, terms: [{ key: 'me', value: '' }] });
		expect(parseAuditFilterQuery('me:maybe')).toEqual({
			ok: false,
			error: 'The me filter expects true or false.',
		});
	});

	it('validates action names against the server wire names', () => {
		expect(parseAuditFilterQuery('action:connect').ok).toBe(false);
		for (const action of AUDIT_ACTION_NAMES) {
			expect(parseAuditFilterQuery(`action:${action}`).ok, action).toBe(true);
		}
	});

	it('requires RFC 3339 timestamps for the date bounds', () => {
		expect(parseAuditFilterQuery('date_from:2026-01-01').ok).toBe(false);
		expect(parseAuditFilterQuery('date_to:2026-01-01T00:00:00Z').ok).toBe(true);
	});

	it('rejects unterminated quoted values and stray separators', () => {
		expect(parseAuditFilterQuery('username:"ada').ok).toBe(false);
		expect(parseAuditFilterQuery(':login').ok).toBe(false);
	});

	it('treats a blank draft as “no filter” so Clear can commit it', () => {
		expect(parseAuditFilterQuery('')).toEqual({ ok: true, terms: [] });
		expect(parseAuditFilterQuery('   ')).toEqual({ ok: true, terms: [] });
	});
});

describe('audit filter canonical form (apply/clear)', () => {
	it('formats terms back into one q string, quoting values with spaces', () => {
		const parsed = parseAuditFilterQuery('  username=ada   resource_target:"build 7"  ');
		expect(parsed.ok && formatAuditFilterQuery(parsed.terms)).toBe(
			'username:ada resource_target:"build 7"'
		);
	});

	it('keeps the bare me form and escapes quotes in values', () => {
		expect(parsed('me')).toBe('me');
		expect(parsed('me:false')).toBe('me:false');
		expect(parsed('resource_target:a"b')).toBe('resource_target:"a\\"b"');
	});

	it('round-trips: re-parsing the canonical string yields the same terms', () => {
		const draft = 'action:login username=ada resource_target:"build 7"';
		const first = parseAuditFilterQuery(draft);
		expect(first.ok).toBe(true);
		if (!first.ok) return;
		const second = parseAuditFilterQuery(formatAuditFilterQuery(first.terms));
		expect(second).toEqual(first);
	});

	it('clearing (empty canonical string) means no filter is applied', () => {
		expect(parsed('')).toBe('');
	});
});

function parsed(raw: string): string {
	const result = parseAuditFilterQuery(raw);
	return result.ok ? formatAuditFilterQuery(result.terms) : `error: ${result.error}`;
}

describe('audit log query wiring', () => {
	const logRow = {
		id: 'audit-1',
		time: '2026-01-01T00:00:00Z',
		action: 'login',
		resource_type: 'user',
		status_code: 200,
	};

	function pageResponse(items: unknown[], status = 200): Response {
		return new Response(JSON.stringify({ items, next_cursor: null }), {
			status,
			headers: { 'Content-Type': 'application/json' },
		});
	}

	it('rides the applied filter in the query key and the q parameter', async () => {
		const fetchMock = vi.fn<Fetch>(async () => pageResponse([logRow]));
		vi.stubGlobal('fetch', fetchMock);

		const options = auditLogsQueryOptions({ q: 'action:login' });
		expect(options.queryKey).toEqual(['audit', { q: 'action:login' }]);
		const queryFn = options.queryFn as unknown as () => Promise<unknown[]>;
		await expect(queryFn()).resolves.toEqual([logRow]);

		const url = new URL(String(fetchMock.mock.calls[0][0]), 'https://libredev.test');
		expect(url.searchParams.get('q')).toBe('action:login');
	});

	it('distinguishes a failed request from an empty log', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () => pageResponse([], 500))
		);
		const failing = auditLogsQueryOptions();
		const queryFn = failing.queryFn as unknown as () => Promise<unknown[]>;
		await expect(queryFn()).rejects.toThrow();

		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(async () => pageResponse([]))
		);
		const empty = auditLogsQueryOptions();
		await expect((empty.queryFn as unknown as () => Promise<unknown[]>)()).resolves.toEqual([]);
	});

	it('surfaces failures immediately (retry: 0) and recovers on user retry', async () => {
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(pageResponse([], 500))
			.mockResolvedValueOnce(pageResponse([logRow]));
		vi.stubGlobal('fetch', fetchMock);

		const options = auditLogsQueryOptions();
		expect(options.retry).toBe(0);
		const queryFn = options.queryFn as unknown as () => Promise<unknown[]>;
		await expect(queryFn()).rejects.toThrow();
		await expect(queryFn()).resolves.toEqual([logRow]);
	});
});
