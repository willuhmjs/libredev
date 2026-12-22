/**
 * Notification inbox API. Matches the delivered server module
 * `crates/libredev-server/src/backfill/notifications.rs` plus the routes the
 * NOTIFY-INBOX lane (`libredev-specs/lanes/NOTIFY-INBOX.md`, contract source
 * of truth) adds alongside it:
 *
 *   GET  /notifications        (limit, after, unread) -> Page<InboxNotification>
 *   GET  /notifications/unread                          -> { count: number }
 *   PUT  /notifications/read   { ids: string[] }        -> { updated: number }
 *
 * Rows come from `inbox_notifications` (the libredev-notify InboxChannel
 * table); the list is newest-first and excludes archived rows. Read state is
 * the only mutation: R2 is the inbox alone, so no email/webhook/pager
 * integration settings exist and the delivered row has no severity column
 * (the field is omitted rather than invented).
 *
 * Assumptions resolved against the delivered routes: the unread response is
 * `{ count }` (`notify/handlers.rs UnreadCount`) and mark-read is served by
 * both verbs at `/notifications/read`: `notify::routes` mounts the PUT with
 * the delivered `{ ids }` / `{ updated }` body, and the backfill router keeps
 * the POST alias. The client uses the PUT.
 */

import { api } from './client';
import type { Page } from './types.gen';

/** One inbox row (`backfill/notifications.rs InboxNotification`). */
export interface InboxNotification {
	id: string;
	title: string;
	content: string;
	created_at: string;
	/** `read_at IS NULL` inverted: true once the user has seen it. */
	read: boolean;
	/** Notification template public id; the UI filters with it, never shows it raw. */
	template_name: string;
}

/** `GET /notifications/unread` body: total unread rows, not one page's worth. */
export interface UnreadCount {
	count: number;
}

export interface InboxFilter {
	/** 1..=100; server default 20. */
	limit?: number;
	/** Opaque keyset cursor from a previous `next_cursor`. */
	after?: string;
	/** true: unread only; false: read only; undefined: both. */
	unread?: boolean;
}

function inboxQuery({ limit, after, unread }: InboxFilter): string {
	const search = new URLSearchParams();
	if (limit !== undefined) search.set('limit', String(limit));
	if (after) search.set('after', after);
	if (unread !== undefined) search.set('unread', String(unread));
	const qs = search.toString();
	return qs ? `?${qs}` : '';
}

/** `GET /notifications`: the caller's inbox, newest first; archived excluded. */
export function listInbox(filter: InboxFilter = {}): Promise<Page<InboxNotification>> {
	return api<Page<InboxNotification>>(`/notifications${inboxQuery(filter)}`);
}

/** `GET /notifications/unread`: the unread badge count across all pages. */
export function getUnreadCount(): Promise<UnreadCount> {
	return api<UnreadCount>('/notifications/unread');
}

/** `PUT /notifications/read`: idempotent; foreign/known ids are skipped. */
export function markNotificationsRead(ids: readonly string[]): Promise<{ updated: number }> {
	return api<{ updated: number }>('/notifications/read', {
		method: 'PUT',
		body: { ids: [...ids] },
	});
}
