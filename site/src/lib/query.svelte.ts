import {
	createQuery,
	type CreateQueryOptions,
	type CreateQueryResult,
	type QueryKey,
} from '@tanstack/svelte-query';

/**
 * Create a query whose options track the reactive values read by the factory.
 * TanStack Query v6 reads this accessor in its own reactive context, so route
 * params and upstream query data can change the key and enabled state.
 */
export function reactiveQuery<T, TData = T, TQueryKey extends QueryKey = QueryKey>(
	factory: () => CreateQueryOptions<T, Error, TData, TQueryKey>
): CreateQueryResult<TData, Error> {
	return createQuery(factory);
}
