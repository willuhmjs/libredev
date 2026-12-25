import type { QueryClient } from '@tanstack/svelte-query';
import { cursorStorageKey, openEventStream, type StreamHandle, type StreamStatus } from '../stream';
import { notificationKeys } from './notifications';

/** The mounted SSE route (server: `realtime::routes`, relative to `/api/v1`). */
export const NOTIFICATIONS_STREAM_PATH = '/notifications/stream';

let followHandle: StreamHandle | null = null;
let followClient: QueryClient | null = null;
let followers = 0;
let generation = 0;
let status: StreamStatus = 'idle';
const statusListeners = new Set<(status: StreamStatus) => void>();

function publishStatus(): void {
	for (const listener of [...statusListeners]) listener(status);
}

function closeFollow(): void {
	const handle = followHandle;
	followHandle = null;
	followClient = null;
	status = 'idle';
	handle?.close();
	publishStatus();
}

/**
 * Refresh every notification projection from REST. The unread query is
 * refetched explicitly because a stream frame has no `unread_count`; the
 * non-cancelling refetch shares the family invalidation's in-flight request
 * instead of issuing a second count request.
 */
function refreshNotifications(queryClient: QueryClient): void {
	void queryClient.invalidateQueries({ queryKey: notificationKeys.all });
	void queryClient.refetchQueries(
		{ queryKey: notificationKeys.unread, type: 'active' },
		{ cancelRefetch: false }
	);
}

/**
 * Follow the caller's notification deliveries for the lifetime of one layout
 * consumer. Calls share one stream; the returned cleanup releases that
 * consumer, and the last cleanup closes the transport. The cursor persists
 * across reconnects and reloads through `openEventStream`.
 */
export function followNotifications(queryClient: QueryClient): () => void {
	const ticket = generation;
	followers += 1;

	if (!followHandle) {
		followClient = queryClient;
		const refresh = (): void => {
			if (followClient) refreshNotifications(followClient);
		};
		followHandle = openEventStream({
			path: NOTIFICATIONS_STREAM_PATH,
			key: NOTIFICATIONS_STREAM_PATH,
			persistCursor: true,
			onFrame: refresh,
			onResync: refresh,
			onStatus: (next) => {
				status = next;
				publishStatus();
			},
		});
	}

	let released = false;
	return () => {
		// `stopNotificationFollow` starts a new generation on logout. An old
		// layout cleanup must not tear down a follower for a subsequent login.
		if (released || ticket !== generation) return;
		released = true;
		followers = Math.max(0, followers - 1);
		if (followers === 0) closeFollow();
	};
}

/** Stop immediately on logout and prevent a previous user's cursor being reused. */
export function stopNotificationFollow(): void {
	generation += 1;
	followers = 0;
	closeFollow();
	if (typeof sessionStorage !== 'undefined') {
		try {
			sessionStorage.removeItem(cursorStorageKey(NOTIFICATIONS_STREAM_PATH));
		} catch {
			// Storage is only an optimization; teardown still succeeds without it.
		}
	}
}

/** Notification-specific status; unrelated live streams cannot mask polling. */
export function notificationFollowStatus(): StreamStatus {
	return status;
}

/** Svelte-store-compatible subscription with an immediate current value. */
export function subscribeNotificationFollowStatus(
	listener: (status: StreamStatus) => void
): () => void {
	statusListeners.add(listener);
	listener(status);
	return () => {
		statusListeners.delete(listener);
	};
}

/** Short, honest labels for the shell's accessible notification status. */
export function notificationStatusLabel(value: StreamStatus): string {
	switch (value) {
		case 'live':
			return 'Inbox live';
		case 'reconnecting':
			return 'Inbox reconnecting; REST polling';
		case 'polling':
		case 'idle':
			return 'Inbox REST polling';
	}
}
