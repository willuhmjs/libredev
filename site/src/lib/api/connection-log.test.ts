import { afterEach, describe, expect, it, vi } from 'vitest';
import { connectionLogQuery, getConnectionLogs, MAX_CONNECTION_PAGE } from './connection-log';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

afterEach(() => {
	vi.unstubAllGlobals();
});

function stubFetch(response: Response) {
	const fetchMock = vi.fn<Fetch>(async () => response);
	vi.stubGlobal('fetch', fetchMock);
	return fetchMock;
}

/** One projected row exactly as the connectionlog store serializes it. */
function row(overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		id: '0197c0a1-0000-7000-8000-000000000001',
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
		destination: 'db.internal:5432',
		ip: '203.0.113.9',
		user_agent: 'libredev-cli/1.0',
		code: 0,
		rx_bytes: 1234,
		tx_bytes: 5678,
		client_session_id: 'session-1',
		...overrides,
	};
}

describe('connectionLogQuery', () => {
	it('drops empty and undefined values so absent filters stay open', () => {
		expect(connectionLogQuery({})).toBe('');
		expect(
			connectionLogQuery({ method: undefined, username: '   ', after: 'cursor-1', limit: 50 })
		).toBe('?after=cursor-1&limit=50');
	});

	it('encodes the filter vocabulary with the server parameter names', () => {
		const qs = connectionLogQuery({
			q: 'method:tunnel',
			organization: 'alpha',
			workspace_owner: 'me',
			workspace_id: 'ws-1',
			agent_id: 'ag-1',
			connection_id: 'c-1',
			client_session_id: 's-1',
			method: 'port_forwarding',
			status: 'ongoing',
			connected_after: '2026-12-01T00:00:00Z',
			connected_before: '2026-12-31T00:00:00Z',
		});
		const params = new URLSearchParams(qs.slice(1));
		for (const key of [
			'q',
			'organization',
			'workspace_owner',
			'workspace_id',
			'agent_id',
			'connection_id',
			'client_session_id',
			'method',
			'status',
			'connected_after',
			'connected_before',
		]) {
			expect(params.get(key), key).toBeTruthy();
		}
	});
});

describe('getConnectionLogs', () => {
	it('requests the canonical connectionlog path and passes the page through', async () => {
		const page = { items: [row()], next_cursor: 'cursor-2', total: 7, count_cap: 2000 };
		const fetchMock = stubFetch(jsonResponse(page));
		await expect(getConnectionLogs({ method: 'ssh', limit: 50 })).resolves.toEqual(page);
		expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/connectionlog?method=ssh&limit=50');
	});

	it('passes unknown users and optional destinations through as explicit nulls', async () => {
		const page = {
			items: [
				row({
					user_id: null,
					username: null,
					email: null,
					destination: null,
					client_session_id: null,
				}),
			],
			next_cursor: 'cursor-2',
			total: 2000,
			count_cap: 2000,
		};
		stubFetch(jsonResponse(page));
		const fetched = await getConnectionLogs();
		expect(fetched).toEqual(page);
		expect(fetched.items[0]?.user_id).toBeNull();
		expect(fetched.items[0]?.workspace_owner).toBe('ada');
		expect(fetched.items[0]?.destination).toBeNull();
		expect(fetched.next_cursor).toBe('cursor-2');
		expect(fetched.total).toBe(fetched.count_cap);
	});

	it('preserves unknown, named, and deleted attribution states without owner fallback', async () => {
		const payload = {
			items: [
				row({
					id: '0197c0a1-0000-7000-8000-000000000010',
					user_id: null,
					username: 'stale-name',
					email: null,
				}),
				row({
					id: '0197c0a1-0000-7000-8000-000000000011',
					user_id: 'user-2',
					username: 'grace',
				}),
				row({
					id: '0197c0a1-0000-7000-8000-000000000012',
					user_id: 'user-3',
					username: null,
					email: null,
				}),
			],
			next_cursor: null,
			total: 3,
			count_cap: 2000,
		};
		stubFetch(jsonResponse(payload));
		const fetched = await getConnectionLogs();
		expect(
			fetched.items.map((item) => ({ user_id: item.user_id, username: item.username }))
		).toEqual([
			{ user_id: null, username: 'stale-name' },
			{ user_id: 'user-2', username: 'grace' },
			{ user_id: 'user-3', username: null },
		]);
		expect(fetched.items[0]?.workspace_owner).toBe('ada');
		expect(fetched.next_cursor).toBeNull();
		expect(fetched.total).toBe(3);
		expect(fetched.count_cap).toBe(2000);
	});

	it('accepts legacy rows with null attribution and no destination key', async () => {
		const legacy = row({
			user_id: null,
			username: null,
			email: null,
			client_session_id: null,
		});
		delete legacy.destination;
		const payload = { items: [legacy], next_cursor: null, total: 1, count_cap: 2000 };
		stubFetch(jsonResponse(payload));
		const fetched = await getConnectionLogs();
		expect(fetched.items[0]?.user_id).toBeNull();
		expect(fetched.items[0]?.username).toBeNull();
		expect(fetched.items[0]?.destination).toBeUndefined();
		expect(fetched.next_cursor).toBeNull();
		expect(fetched.total).toBe(1);
		expect(fetched.count_cap).toBe(2000);
	});

	it('carries the wire contract the pager reducer depends on', async () => {
		const page = {
			items: [
				row(),
				row({
					id: '0197c0a1-0000-7000-8000-000000000002',
					method: 'reconnecting_pty',
					disconnect_time: null,
					disconnect_reason: null,
					code: null,
					rx_bytes: null,
					tx_bytes: null,
				}),
			],
			next_cursor: null,
			total: 2,
			count_cap: 2000,
		};
		stubFetch(jsonResponse(page));
		const fetched = await getConnectionLogs();
		expect(fetched.next_cursor).toBeNull();
		expect(fetched.items[1]).toMatchObject({
			method: 'reconnecting_pty',
			disconnect_time: null,
			rx_bytes: null,
		});
	});

	it('surfaces a cross-organization narrowing refusal as an ApiError', async () => {
		stubFetch(jsonResponse({ message: 'nope', code: 'FORBIDDEN' }, 403));
		await expect(getConnectionLogs({ organization: 'beta' })).rejects.toMatchObject({
			name: 'ApiError',
			status: 403,
		});
	});

	it('replays the opaque cursor verbatim as the next `after`', async () => {
		const fetchMock = stubFetch(
			jsonResponse({ items: [], next_cursor: null, total: 0, count_cap: 2000 })
		);
		await getConnectionLogs({ after: '0123456789abcdef00000000000000000000000000000001' });
		expect(fetchMock.mock.calls[0]?.[0]).toBe(
			'/api/v1/connectionlog?after=0123456789abcdef00000000000000000000000000000001'
		);
	});
});

describe('MAX_CONNECTION_PAGE', () => {
	it('matches the server page cap so over-cap requests cannot ship', () => {
		expect(MAX_CONNECTION_PAGE).toBe(200);
	});
});
