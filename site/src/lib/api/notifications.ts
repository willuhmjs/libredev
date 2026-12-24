/**
 * Notification inbox, per-template preferences, and deployment delivery
 * settings. Inbox rows come from `inbox_notifications`; preferences are
 * explicit per-user template rows and templates supply their default state.
 */

import { ApiError, api } from './client';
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

/**
 * `PUT /notifications/inbox/read-all`: mark EVERY unread inbox row read,
 * across all pages — not just the rows the UI has loaded. Idempotent;
 * `updated` counts the rows that actually transitioned.
 */
export function markAllInboxRead(): Promise<{ updated: number }> {
	return api<{ updated: number }>('/notifications/inbox/read-all', {
		method: 'PUT',
		body: {},
	});
}

/** `PUT /notifications/inbox/{id}/read` reply: transition count + state echo. */
export interface SetRowReadResult {
	/** 1 when the row changed, 0 when it already held the requested state. */
	updated: number;
	/** The row's read state after the call. */
	read: boolean;
}

/**
 * `PUT /notifications/inbox/{id}/read`: move one of the caller's own rows
 * to the requested read state (both `true` = read and `false` = unread
 * transitions are supported). Idempotent; foreign or unknown ids are 404.
 */
export function setNotificationRead(id: string, read: boolean): Promise<SetRowReadResult> {
	return api<SetRowReadResult>(`/notifications/inbox/${encodeURIComponent(id)}/read`, {
		method: 'PUT',
		body: { read },
	});
}

/** One explicit per-user template preference. */
export interface NotificationPreference {
	/** Template id, also available as `notification_template_id` for Rust DTO compatibility. */
	id: string;
	notification_template_id?: string;
	disabled: boolean;
	updated_at: string;
}

/** Template metadata needed to render a preference control. */
export interface NotificationTemplate {
	id: string;
	name: string;
	group_name: string;
	enabled_by_default: boolean;
	methods: string[];
	/** Primary route for single-route administration; `methods` retains the complete set. */
	method?: string;
}

export interface NotificationsSettings {
	notifier_paused: boolean;
}

export interface DispatchMethods {
	available: string[];
	default: string;
}

/** Read the caller's explicit preferences; absence means the template default. */
export function getNotificationPreferences(user = 'me'): Promise<NotificationPreference[]> {
	return api<NotificationPreference[]>(
		`/users/${encodeURIComponent(user)}/notifications/preferences`
	);
}

/** Update a sparse template-id-to-disabled map and return all explicit rows. */
export function updateNotificationPreferences(
	user: string,
	templateDisabledMap: Readonly<Record<string, boolean>>
): Promise<NotificationPreference[]> {
	return api<NotificationPreference[]>(
		`/users/${encodeURIComponent(user)}/notifications/preferences`,
		{
			method: 'PUT',
			body: { template_disabled_map: { ...templateDisabledMap } },
		}
	);
}

/** Live templates used by the settings page. */
export function listNotificationTemplates(): Promise<NotificationTemplate[]> {
	return api<NotificationTemplate[]>('/notifications/templates');
}

/**
 * Set one event template's delivery route. A `304` means the requested route
 * was already active and is a successful no-change result for the UI.
 */
export async function updateNotificationTemplateMethod(
	templateId: string,
	method: string
): Promise<NotificationTemplate | null> {
	try {
		return await api<NotificationTemplate>(
			`/notifications/templates/${encodeURIComponent(templateId)}/method`,
			{
				method: 'PUT',
				body: { method },
			}
		);
	} catch (error) {
		if (error instanceof ApiError && error.status === 304) return null;
		throw error;
	}
}

/** Read deployment pause state; this endpoint is available to every member. */
export function getNotificationSettings(): Promise<NotificationsSettings> {
	return api<NotificationsSettings>('/notifications/settings');
}

/** Pause or resume delivery. The server enforces deployment-admin RBAC. */
export function updateNotificationSettings(
	settings: NotificationsSettings
): Promise<NotificationsSettings> {
	return api<NotificationsSettings>('/notifications/settings', {
		method: 'PUT',
		body: settings,
	});
}

/** Configured external transports and the deployment default. */
export function getDispatchMethods(): Promise<DispatchMethods> {
	return api<DispatchMethods>('/notifications/dispatch-methods');
}

/** Queue a test notification; empty method selects the deployment default. */
export function sendTestNotification(method?: string): Promise<void> {
	return api<void>('/notifications/test', {
		method: 'POST',
		body: method ? { method } : {},
	});
}

/** Queue a self-addressed custom notification. */
export function sendCustomNotification(title: string, message: string): Promise<void> {
	return api<void>('/notifications/custom', {
		method: 'POST',
		body: { content: { title, message } },
	});
}
