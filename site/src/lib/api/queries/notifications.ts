import { queryOptions, type CreateMutationOptions } from '@tanstack/svelte-query';
import {
	getUnreadCount,
	listInbox,
	markNotificationsRead,
	type InboxFilter,
} from '../notifications';

const ALL = ['notifications'] as const;

export const notificationKeys = {
	all: ALL,
	inbox: (filter: Record<string, unknown>) => [...ALL, 'inbox', filter] as const,
	unread: [...ALL, 'unread'] as const,
};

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
