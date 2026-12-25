import { readFileSync } from 'node:fs';
import {
	QueryClient,
	QueryObserver,
	type QueryClient as QueryClientType,
} from '@tanstack/svelte-query';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { InboxNotification } from '../notifications';
import { cursorStorageKey, type StreamStatus } from '../stream';
import {
	followNotifications,
	NOTIFICATIONS_STREAM_PATH,
	notificationFollowStatus,
	notificationStatusLabel,
	stopNotificationFollow,
	subscribeNotificationFollowStatus,
} from './notification-follow';
import {
	NOTIFICATION_REST_POLL_INTERVAL_MS,
	dedupeInboxNotifications,
	notificationKeys,
	notificationsInboxQueryOptions,
	notificationsUnreadCountQueryOptions,
} from './notifications';
import { inboxQueryOptions } from './directories';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

interface SseTransport {
	response: Response;
	push(text: string): void;
	end(): void;
}

function sseTransport(): SseTransport {
	let controller!: ReadableStreamDefaultController<Uint8Array>;
	const stream = new ReadableStream<Uint8Array>({
		start(c) {
			controller = c;
		},
	});
	const encoder = new TextEncoder();
	return {
		response: new Response(stream, {
			status: 200,
			headers: { 'Content-Type': 'text/event-stream' },
		}),
		push(text) {
			controller.enqueue(encoder.encode(text));
		},
		end() {
			controller.close();
		},
	};
}

function mockClient() {
	const invalidateQueries = vi.fn(async () => undefined);
	const refetchQueries = vi.fn(async () => undefined);
	return {
		client: { invalidateQueries, refetchQueries } as unknown as QueryClientType,
		invalidateQueries,
		refetchQueries,
	};
}

function requestHeaders(fetchMock: ReturnType<typeof vi.fn<Fetch>>, call = 0): Headers {
	return new Headers((fetchMock.mock.calls[call]?.[1] as RequestInit | undefined)?.headers);
}

async function flushStream(): Promise<void> {
	await vi.advanceTimersByTimeAsync(0);
}

afterEach(() => {
	stopNotificationFollow();
	vi.useRealTimers();
	vi.unstubAllGlobals();
	vi.restoreAllMocks();
});

describe('notification follower', () => {
	it('invalidates the notification family and explicitly refetches unread on a frame', async () => {
		vi.useFakeTimers();
		const transport = sseTransport();
		const fetchMock = vi.fn<Fetch>().mockResolvedValue(transport.response);
		vi.stubGlobal('fetch', fetchMock);
		const { client, invalidateQueries, refetchQueries } = mockClient();
		const release = followNotifications(client);
		await flushStream();

		expect(String(fetchMock.mock.calls[0]?.[0])).toBe(`/api/v1${NOTIFICATIONS_STREAM_PATH}`);
		transport.push(
			'id: 018f0000-0000-7000-8000-000000000001\ndata: {"id":"018f0000-0000-7000-8000-000000000001","title":"Build finished"}\n\n'
		);
		await flushStream();

		expect(invalidateQueries).toHaveBeenCalledWith({ queryKey: notificationKeys.all });
		expect(refetchQueries).toHaveBeenCalledWith(
			{ queryKey: notificationKeys.unread, type: 'active' },
			{ cancelRefetch: false }
		);
		release();
	});

	it('refetches an active unread REST query once when a frame arrives', async () => {
		vi.useFakeTimers();
		const transport = sseTransport();
		const fetchMock = vi.fn<Fetch>(async (input) => {
			if (String(input).endsWith(NOTIFICATIONS_STREAM_PATH)) return transport.response;
			return new Response(JSON.stringify({ count: 4 }), {
				status: 200,
				headers: { 'Content-Type': 'application/json' },
			});
		});
		vi.stubGlobal('fetch', fetchMock);
		const queryClient = new QueryClient({ defaultOptions: { queries: { retry: 0 } } });
		const observer = new QueryObserver(queryClient, notificationsUnreadCountQueryOptions());
		const unsubscribe = observer.subscribe(() => undefined);
		await flushStream();
		const unreadRequests = () =>
			fetchMock.mock.calls.filter(([input]) => String(input).endsWith('/notifications/unread'));
		expect(unreadRequests()).toHaveLength(1);

		const release = followNotifications(queryClient);
		await flushStream();
		transport.push('id: 42\ndata: {"id":"42","title":"New notification"}\n\n');
		await flushStream();
		await flushStream();

		expect(unreadRequests()).toHaveLength(2);
		expect(observer.getCurrentResult().data).toEqual({ count: 4 });
		release();
		unsubscribe();
		queryClient.clear();
	});

	it('invalidates and refetches unread again on terminal resync', async () => {
		vi.useFakeTimers();
		const first = sseTransport();
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(first.response)
			.mockResolvedValue(new Response('{}', { status: 404 }));
		vi.stubGlobal('fetch', fetchMock);
		const { client, invalidateQueries, refetchQueries } = mockClient();
		const release = followNotifications(client);
		await flushStream();

		first.push('event: resync\ndata: {"reason":"overflow"}\n\n');
		await flushStream();
		expect(invalidateQueries).toHaveBeenCalledTimes(1);
		expect(refetchQueries).toHaveBeenCalledTimes(1);
		await vi.advanceTimersByTimeAsync(500);
		await flushStream();
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(requestHeaders(fetchMock, 1).get('Last-Event-ID')).toBeNull();
		release();
	});

	it('resumes a persisted cursor on the first connection', async () => {
		vi.useFakeTimers();
		const values = new Map<string, string>([
			[cursorStorageKey(NOTIFICATIONS_STREAM_PATH), 'saved-notification-id'],
		]);
		vi.stubGlobal('sessionStorage', {
			getItem: (key: string) => values.get(key) ?? null,
			setItem: (key: string, value: string) => values.set(key, value),
			removeItem: (key: string) => values.delete(key),
		});
		const fetchMock = vi.fn<Fetch>().mockResolvedValue(new Response('{}', { status: 404 }));
		vi.stubGlobal('fetch', fetchMock);
		const { client } = mockClient();
		const release = followNotifications(client);
		await flushStream();

		expect(requestHeaders(fetchMock).get('Last-Event-ID')).toBe('saved-notification-id');
		release();
	});

	it('reconnects after a dropped stream with Last-Event-ID', async () => {
		vi.useFakeTimers();
		const first = sseTransport();
		const second = sseTransport();
		const fetchMock = vi
			.fn<Fetch>()
			.mockResolvedValueOnce(first.response)
			.mockResolvedValueOnce(second.response);
		vi.stubGlobal('fetch', fetchMock);
		const { client } = mockClient();
		const release = followNotifications(client);
		await flushStream();
		first.push('id: 42\ndata: {"id":"42"}\n\n');
		await flushStream();
		first.end();

		await vi.advanceTimersByTimeAsync(499);
		expect(fetchMock).toHaveBeenCalledTimes(1);
		await vi.advanceTimersByTimeAsync(1);
		await flushStream();
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(requestHeaders(fetchMock, 1).get('Last-Event-ID')).toBe('42');
		expect(notificationFollowStatus()).toBe('live');
		release();
	});

	it('shares exactly one follower and closes it after the last cleanup', async () => {
		vi.useFakeTimers();
		const transport = sseTransport();
		const fetchMock = vi.fn<Fetch>().mockResolvedValue(transport.response);
		vi.stubGlobal('fetch', fetchMock);
		const { client } = mockClient();
		const releaseFirst = followNotifications(client);
		const releaseSecond = followNotifications(client);
		await flushStream();
		expect(fetchMock).toHaveBeenCalledTimes(1);

		releaseFirst();
		expect(notificationFollowStatus()).toBe('live');
		releaseSecond();
		expect(notificationFollowStatus()).toBe('idle');
		expect((fetchMock.mock.calls[0]?.[1] as RequestInit).signal?.aborted).toBe(true);
	});

	it('tears down on unmount cleanup and logout, clearing the logout cursor', async () => {
		vi.useFakeTimers();
		const values = new Map<string, string>();
		vi.stubGlobal('sessionStorage', {
			getItem: (key: string) => values.get(key) ?? null,
			setItem: (key: string, value: string) => values.set(key, value),
			removeItem: (key: string) => values.delete(key),
		});
		const transport = sseTransport();
		const fetchMock = vi.fn<Fetch>().mockResolvedValue(transport.response);
		vi.stubGlobal('fetch', fetchMock);
		const { client } = mockClient();
		const release = followNotifications(client);
		await flushStream();
		transport.push('id: 42\ndata: {"id":"42"}\n\n');
		await flushStream();
		expect(values.has(cursorStorageKey(NOTIFICATIONS_STREAM_PATH))).toBe(true);

		stopNotificationFollow();
		expect(notificationFollowStatus()).toBe('idle');
		expect(values.has(cursorStorageKey(NOTIFICATIONS_STREAM_PATH))).toBe(false);
		expect((fetchMock.mock.calls[0]?.[1] as RequestInit).signal?.aborted).toBe(true);
		release();
	});

	it('degrades honestly to accessible REST-polling status when the route is unavailable', async () => {
		vi.useFakeTimers();
		const fetchMock = vi.fn<Fetch>().mockResolvedValue(new Response('{}', { status: 404 }));
		vi.stubGlobal('fetch', fetchMock);
		const { client } = mockClient();
		const statuses: StreamStatus[] = [];
		const unsubscribe = subscribeNotificationFollowStatus((status) => statuses.push(status));
		const release = followNotifications(client);
		await flushStream();

		expect(notificationFollowStatus()).toBe('polling');
		expect(statuses.at(-1)).toBe('polling');
		expect(notificationStatusLabel('polling')).toBe('Inbox REST polling');
		expect(notificationStatusLabel('reconnecting')).toContain('REST polling');
		expect(
			(notificationsInboxQueryOptions() as unknown as { refetchInterval: number }).refetchInterval
		).toBe(NOTIFICATION_REST_POLL_INTERVAL_MS);
		expect(
			(notificationsUnreadCountQueryOptions() as unknown as { refetchInterval: number })
				.refetchInterval
		).toBe(NOTIFICATION_REST_POLL_INTERVAL_MS);
		expect((inboxQueryOptions() as unknown as { refetchInterval: number }).refetchInterval).toBe(
			NOTIFICATION_REST_POLL_INTERVAL_MS
		);
		release();
		unsubscribe();
	});

	it('deduplicates overlapping inbox pages with the newest row winning', () => {
		const row = (id: string, title: string, read = false): InboxNotification => ({
			id,
			title,
			content: '',
			created_at: '2026-01-01T00:00:00Z',
			read,
			template_name: 'build',
		});
		const current = row('1', 'current', true);
		const stale = row('1', 'stale');
		const second = row('2', 'second');
		expect(dedupeInboxNotifications([current, stale, second])).toEqual([current, second]);
	});
});

describe('Svelte wiring source contracts', () => {
	const layout = readFileSync(
		new URL('../../../routes/(app)/+layout.svelte', import.meta.url),
		'utf8'
	);
	const shell = readFileSync(
		new URL('../../../lib/components/app-shell.svelte', import.meta.url),
		'utf8'
	);
	const inbox = readFileSync(
		new URL('../../../routes/(app)/notifications/+page.svelte', import.meta.url),
		'utf8'
	);

	it('mounts one layout follower with cleanup and explicit logout teardown', () => {
		expect(layout).toContain('return followNotifications(queryClient)');
		expect(shell).toContain('stopNotificationFollow()');
	});

	it('exposes an accessible notification status and query-backed older pages', () => {
		expect(shell).toContain('role="status"');
		expect(shell).toContain('Notification updates:');
		expect(shell).toContain('notificationStatusLabel($notificationStatus)');
		expect(inbox).toContain('createQueries');
		expect(inbox).toContain('dedupeInboxNotifications(rows)');
	});
});
