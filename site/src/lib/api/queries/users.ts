import { queryOptions } from '@tanstack/svelte-query';
import { getUser, listUsers, type UsersFilter } from '../users';

export const userKeys = {
	all: ['users'] as const,
	page: (filter: Record<string, unknown>) => [...userKeys.all, 'page', filter] as const,
	byId: (identifier: string) => [...userKeys.all, 'by-id', identifier] as const,
};

/** Cursor-paginated `GET /users` page (tabs map to `status`). */
export const usersPageQueryOptions = (filter: UsersFilter = {}) =>
	queryOptions({
		queryKey: userKeys.page({
			q: filter.q,
			status: filter.status,
			organization_id: filter.organization_id,
			after: filter.after,
			limit: filter.limit ?? 50,
		}),
		queryFn: () => listUsers({ limit: 50, ...filter }),
		retry: 0,
	});

/** `GET /users/{username-or-id}`; the detail route accepts either form. */
export const userQueryOptions = (identifier: string | undefined) =>
	queryOptions({
		queryKey: userKeys.byId(identifier ?? ''),
		queryFn: () => getUser(identifier ?? ''),
		enabled: Boolean(identifier),
		retry: 0,
	});
