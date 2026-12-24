import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from './api/client';
import { TERMINAL_JOB_STATUSES } from './api/provisioners';
import { provisionersQueryOptions } from './api/queries/directories';
import {
	DAEMON_RETENTION_WINDOW_DAYS,
	PROVISIONER_EMPTY_DESCRIPTION,
	PROVISIONER_EMPTY_TITLE,
	PROVISIONER_UNAVAILABLE_DESCRIPTION,
	PROVISIONER_UNAVAILABLE_TITLE,
	daemonRetentionNotice,
	jobCancelControl,
	jobQueueLabel,
	provisionerErrorTitle,
	resolveProvisionerInventoryState,
} from './provisioner-state';
import type { Provisioner } from './api/types.gen';

// queryOptions is an identity helper; stubbing the svelte-query package keeps
// the node-environment run free of `.svelte` files while exercising the real
// provisioners query factory (vi.mock is hoisted above imports).
vi.mock('@tanstack/svelte-query', () => ({
	queryOptions: <T>(options: T): T => options,
}));

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const apiError = (status: number, message = 'Request failed') => new ApiError(status, { message });

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('provisioner inventory state resolution', () => {
	it('is loading only while no response has arrived yet', () => {
		expect(
			resolveProvisionerInventoryState({
				pending: true,
				error: null,
				hasData: false,
				daemonCount: 0,
			})
		).toBe('loading');
	});

	it('never presents a failed request as “no provisioner daemons”', () => {
		expect(
			resolveProvisionerInventoryState({
				pending: false,
				error: apiError(500, 'boom'),
				hasData: false,
				daemonCount: 0,
			})
		).toBe('error');
		expect(provisionerErrorTitle(apiError(500, 'boom'))).toBe('Provisioner daemons unavailable');
	});

	it('labels an inventory this deployment does not serve as unavailable, not zero daemons', () => {
		// A mounted list route answers 200 even when empty, so 404/503/offline
		// mean the API surface itself is missing, not an empty fleet.
		for (const error of [apiError(404), apiError(503), apiError(0, 'offline')]) {
			expect(
				resolveProvisionerInventoryState({
					pending: false,
					error,
					hasData: false,
					daemonCount: 0,
				})
			).toBe('unavailable');
			expect(provisionerErrorTitle(error)).toBe(PROVISIONER_UNAVAILABLE_TITLE);
		}
		expect(
			resolveProvisionerInventoryState({
				pending: false,
				error: new ApiError(0, { message: 'down', code: 'UNAVAILABLE' }),
				hasData: false,
				daemonCount: 0,
			})
		).toBe('unavailable');
	});

	it('presents an empty fleet only when the inventory answered successfully', () => {
		expect(
			resolveProvisionerInventoryState({
				pending: false,
				error: null,
				hasData: true,
				daemonCount: 0,
			})
		).toBe('empty');
		expect(
			resolveProvisionerInventoryState({
				pending: false,
				error: null,
				hasData: true,
				daemonCount: 2,
			})
		).toBe('listed');
	});

	it('keeps stale rows visible while a background refresh fails', () => {
		expect(
			resolveProvisionerInventoryState({
				pending: false,
				error: apiError(500, 'boom'),
				hasData: true,
				daemonCount: 1,
			})
		).toBe('listed');
	});
});

describe('provisioner state copy stays honest', () => {
	it('keeps empty and unavailable as distinct, non-overlapping messages', () => {
		expect(PROVISIONER_EMPTY_TITLE).toBe('No provisioner daemons connected');
		expect(PROVISIONER_UNAVAILABLE_TITLE).not.toBe(PROVISIONER_EMPTY_TITLE);
		expect(PROVISIONER_UNAVAILABLE_DESCRIPTION).toContain('zero daemons');
		expect(PROVISIONER_UNAVAILABLE_DESCRIPTION).not.toBe(PROVISIONER_EMPTY_DESCRIPTION);
	});

	it('points the empty state at the supported CLI path, not a key-creation page', () => {
		expect(PROVISIONER_EMPTY_DESCRIPTION).toContain('CLI');
		expect(PROVISIONER_EMPTY_DESCRIPTION.toLowerCase()).not.toContain('create a key');
	});
});

describe('provisioner inventory query wiring', () => {
	it('fails with the route 404 (inventory unavailable), never an empty list', async () => {
		vi.stubGlobal(
			'fetch',
			vi.fn<Fetch>(
				async () =>
					new Response(JSON.stringify({ message: 'not found', code: 'NOT_FOUND' }), {
						status: 404,
						headers: { 'Content-Type': 'application/json' },
					})
			)
		);

		const options = provisionersQueryOptions();
		expect(options.retry).toBe(0);
		const queryFn = options.queryFn as unknown as () => Promise<unknown[]>;
		await expect(queryFn()).rejects.toThrow();

		// The rejection the page feeds its state machine:
		let error: unknown = null;
		try {
			await queryFn();
		} catch (cause) {
			error = cause;
		}
		expect(
			resolveProvisionerInventoryState({
				pending: false,
				error,
				hasData: false,
				daemonCount: 0,
			})
		).toBe('unavailable');
	});

	it('resolves an empty list as a zero-daemon fleet and recovers after retry', async () => {
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(
				new Response(JSON.stringify({ items: [], next_cursor: null }), {
					status: 200,
					headers: { 'Content-Type': 'application/json' },
				})
			)
			.mockResolvedValueOnce(
				new Response(
					JSON.stringify({ items: [{ id: 'p1', name: 'tf', status: 'idle', tags: {} }] }),
					{ status: 200, headers: { 'Content-Type': 'application/json' } }
				)
			);
		vi.stubGlobal('fetch', fetchMock);

		const options = provisionersQueryOptions();
		const queryFn = options.queryFn as unknown as () => Promise<{ id: string }[]>;
		const first = await queryFn();
		expect(
			resolveProvisionerInventoryState({
				pending: false,
				error: null,
				hasData: true,
				daemonCount: first.length,
			})
		).toBe('empty');

		// User-driven retry (the page wires onRetry to refetch) settles on rows.
		const second = await queryFn();
		expect(
			resolveProvisionerInventoryState({
				pending: false,
				error: null,
				hasData: true,
				daemonCount: second.length,
			})
		).toBe('listed');
	});
});

describe('provisioner job cancel control', () => {
	it('offers no action for terminal jobs, armed or not', () => {
		expect([...TERMINAL_JOB_STATUSES].sort()).toEqual(['canceled', 'failed', 'succeeded']);
		for (const status of TERMINAL_JOB_STATUSES) {
			expect(jobCancelControl(status, TERMINAL_JOB_STATUSES, false)).toBe('none');
			// A stale armed flag (e.g. the job finished in the background poll)
			// still must not present a cancel button.
			expect(jobCancelControl(status, TERMINAL_JOB_STATUSES, true)).toBe('none');
		}
	});

	it('requires a second confirm click before anything is sent', () => {
		for (const status of ['pending', 'running', 'canceling']) {
			expect(jobCancelControl(status, TERMINAL_JOB_STATUSES, false)).toBe('request');
			expect(jobCancelControl(status, TERMINAL_JOB_STATUSES, true)).toBe('confirm');
		}
	});

	it('labels the queue only while pending, counting humans from one', () => {
		expect(jobQueueLabel('pending', 0, 3)).toBe('1 of 3');
		expect(jobQueueLabel('pending', 2, 3)).toBe('3 of 3');
		expect(jobQueueLabel('running', 0, 3)).toBe('—');
		expect(jobQueueLabel('canceling', 0, 1)).toBe('—');
		expect(jobQueueLabel('succeeded', 0, 0)).toBe('—');
	});
});

describe('daemon retention explanation', () => {
	const now = new Date('2026-06-15T12:00:00Z');
	const isoDaysAgo = (days: number): string =>
		new Date(now.getTime() - days * 24 * 60 * 60 * 1000).toISOString();

	// The retention window is a server-side default; the explanation labels
	// it, and the tests pin that the same default the reaper ships with.
	const row = (over: Partial<Pick<Provisioner, 'status' | 'last_seen_at' | 'created_at'>>) => ({
		status: 'offline' as Provisioner['status'],
		last_seen_at: isoDaysAgo(1),
		created_at: isoDaysAgo(30),
		...over,
	});

	it('says nothing about live rows', () => {
		expect(daemonRetentionNotice(row({ status: 'idle' }), now)).toBeNull();
		expect(daemonRetentionNotice(row({ status: 'busy' }), now)).toBeNull();
	});

	it('explains a replacement as a plain fresh row (recent, online)', () => {
		// A replacement daemon that re-registered a purged name arrives as a
		// fresh idle row: nothing on the wire distinguishes it, so nothing
		// is invented about its history.
		expect(
			daemonRetentionNotice(
				row({ status: 'idle', last_seen_at: now.toISOString(), created_at: now.toISOString() }),
				now
			)
		).toBeNull();
	});

	it('keeps a recent offline row quiet-but-explained (muted)', () => {
		const notice = daemonRetentionNotice(row({ last_seen_at: isoDaysAgo(1) }), now);
		expect(notice?.severity).toBe('muted');
		expect(notice?.label).toContain('offline for');
		expect(notice?.label).toContain(`${DAEMON_RETENTION_WINDOW_DAYS} days without contact`);
	});

	it('warns about an offline row past the window (danger, reclaimed shortly)', () => {
		const notice = daemonRetentionNotice(row({ last_seen_at: isoDaysAgo(30) }), now);
		expect(notice?.severity).toBe('danger');
		expect(notice?.label).toContain('reclaimed shortly');
		expect(notice?.label).toContain('unless it reconnects');
	});

	it('ages a never-connected row on its registration time', () => {
		const fresh = daemonRetentionNotice(
			row({ last_seen_at: null, created_at: isoDaysAgo(1) }),
			now
		);
		expect(fresh?.severity).toBe('muted');
		expect(fresh?.label).toContain('never connected');
		const ancient = daemonRetentionNotice(
			row({ last_seen_at: null, created_at: isoDaysAgo(30) }),
			now
		);
		expect(ancient?.severity).toBe('danger');
		expect(ancient?.label).toContain('never connected');
		expect(ancient?.label).toContain('reclaimed shortly');
	});

	it('treats an unknown status as unreadable, never as imminently reclaimed', () => {
		const notice = daemonRetentionNotice(row({ status: null, last_seen_at: isoDaysAgo(30) }), now);
		expect(notice?.severity).toBe('muted');
		expect(notice?.label).toContain('status unknown');
	});

	it('never fabricates an age from an unreadable clock', () => {
		const notice = daemonRetentionNotice(
			row({ status: 'offline', last_seen_at: 'not-a-date', created_at: 'also-not-a-date' }),
			now
		);
		expect(notice?.severity).toBe('muted');
		expect(notice?.label).toContain('unknown');
		expect(notice?.label).not.toMatch(/\d/);
	});

	it('follows a deployment-tuned window, not a hardcoded seven', () => {
		const notice = daemonRetentionNotice(row({ last_seen_at: isoDaysAgo(10) }), now, 14);
		expect(notice?.severity).toBe('muted');
		expect(notice?.label).toContain('14 days without contact');
		expect(daemonRetentionNotice(row({ last_seen_at: isoDaysAgo(15) }), now, 14)?.severity).toBe(
			'danger'
		);
	});
});
