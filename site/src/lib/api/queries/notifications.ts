import { queryOptions, type CreateMutationOptions } from '@tanstack/svelte-query';
import {
	getDispatchMethods,
	getNotificationSettings,
	getNotificationPreferences,
	getUnreadCount,
	listInbox,
	listNotificationTemplates,
	markAllInboxRead,
	markNotificationsRead,
	setNotificationRead,
	updateNotificationPreferences,
	updateNotificationTemplateMethod,
	updateNotificationSettings,
	type InboxFilter,
	type InboxNotification,
	type NotificationPreference,
	type NotificationTemplate,
	type NotificationsSettings,
	type SetRowReadResult,
} from '../notifications';

const ALL = ['notifications'] as const;

/** REST remains the backup and the honest fallback when live delivery degrades. */
export const NOTIFICATION_REST_POLL_INTERVAL_MS = 30_000;

export const notificationKeys = {
	all: ALL,
	inbox: (filter: Record<string, unknown>) => [...ALL, 'inbox', filter] as const,
	unread: [...ALL, 'unread'] as const,
	preferences: (user: string) => [...ALL, 'preferences', user] as const,
	templates: [...ALL, 'templates'] as const,
	settings: [...ALL, 'settings'] as const,
	dispatchMethods: [...ALL, 'dispatch-methods'] as const,
};

/** Keep the first (newest) projection of each row when keyset pages overlap. */
export function dedupeInboxNotifications(rows: Iterable<InboxNotification>): InboxNotification[] {
	const merged = new Map<string, InboxNotification>();
	for (const row of rows) if (!merged.has(row.id)) merged.set(row.id, row);
	return [...merged.values()];
}

/**
 * One inbox page. Use `notificationsInboxQueryOptions` style paging via
 * the `after` cursor; the bell keeps its own lightweight page in
 * `queries/directories.ts`.
 */
export const notificationsInboxQueryOptions = (filter: InboxFilter = {}) =>
	queryOptions({
		queryKey: notificationKeys.inbox({
			limit: filter.limit ?? 25,
			after: filter.after,
			unread: filter.unread,
		}),
		queryFn: () => listInbox({ limit: 25, ...filter }),
		staleTime: 30_000,
		refetchInterval: NOTIFICATION_REST_POLL_INTERVAL_MS,
		retry: 0,
	});

/**
 * `GET /notifications/unread` for the bell badge. The inbox list is capped
 * per page, so only this count stays honest past the first page. Lives under
 * `notificationKeys.all`, so mark-read invalidation refreshes it.
 */
export const notificationsUnreadCountQueryOptions = () =>
	queryOptions({
		queryKey: notificationKeys.unread,
		queryFn: () => getUnreadCount(),
		staleTime: 30_000,
		refetchInterval: NOTIFICATION_REST_POLL_INTERVAL_MS,
		retry: 0,
	});

/**
 * `PUT /notifications/read`. Idempotent server-side, so re-sending an id is
 * safe; the response count only counts rows that actually transitioned.
 */
export const markNotificationsReadMutationOptions = (): CreateMutationOptions<
	{ updated: number },
	Error,
	string[]
> => ({
	mutationKey: [...notificationKeys.all, 'mark-read'] as const,
	mutationFn: (ids) => markNotificationsRead(ids),
});

/**
 * `PUT /notifications/inbox/read-all`. Inbox-wide by design: the server
 * transitions every unread row the caller owns, including pages the UI has
 * never fetched. Idempotent server-side.
 */
export const markAllInboxReadMutationOptions = (): CreateMutationOptions<
	{ updated: number },
	Error,
	void
> => ({
	mutationKey: [...notificationKeys.all, 'mark-all-read'] as const,
	mutationFn: () => markAllInboxRead(),
});

/**
 * `PUT /notifications/inbox/{id}/read`. Supports BOTH directions:
 * `{ read: true }` marks one row read, `{ read: false }` marks it unread
 * again. Idempotent; unknown/foreign ids reject with 404.
 */
export const setNotificationReadMutationOptions = (): CreateMutationOptions<
	SetRowReadResult,
	Error,
	{ id: string; read: boolean }
> => ({
	mutationKey: [...notificationKeys.all, 'set-row-read'] as const,
	mutationFn: ({ id, read }) => setNotificationRead(id, read),
});

export const notificationPreferencesQueryOptions = (user = 'me') =>
	queryOptions({
		queryKey: notificationKeys.preferences(user),
		queryFn: () => getNotificationPreferences(user),
		staleTime: 30_000,
		retry: 0,
	});

export const notificationTemplatesQueryOptions = () =>
	queryOptions({
		queryKey: notificationKeys.templates,
		queryFn: listNotificationTemplates,
		staleTime: 30_000,
		retry: 0,
	});

export const notificationSettingsQueryOptions = () =>
	queryOptions({
		queryKey: notificationKeys.settings,
		queryFn: getNotificationSettings,
		staleTime: 30_000,
		retry: 0,
	});

export const notificationDispatchMethodsQueryOptions = () =>
	queryOptions({
		queryKey: notificationKeys.dispatchMethods,
		queryFn: getDispatchMethods,
		staleTime: 30_000,
		retry: 0,
	});

/** Mutation options are exported for callers that prefer query-client mutations. */
export const updateNotificationPreferencesMutationOptions = (): CreateMutationOptions<
	NotificationPreference[],
	Error,
	{ user: string; templateDisabledMap: Readonly<Record<string, boolean>> }
> => ({
	mutationKey: [...notificationKeys.all, 'update-preferences'] as const,
	mutationFn: ({ user, templateDisabledMap }) =>
		updateNotificationPreferences(user, templateDisabledMap),
});

export const updateNotificationSettingsMutationOptions = (): CreateMutationOptions<
	NotificationsSettings,
	Error,
	NotificationsSettings
> => ({
	mutationKey: [...notificationKeys.all, 'update-settings'] as const,
	mutationFn: (settings) => updateNotificationSettings(settings),
});

export const updateNotificationTemplateMethodMutationOptions = (): CreateMutationOptions<
	NotificationTemplate | null,
	Error,
	{ templateId: string; method: string }
> => ({
	mutationKey: [...notificationKeys.all, 'update-template-method'] as const,
	mutationFn: ({ templateId, method }) => updateNotificationTemplateMethod(templateId, method),
});
