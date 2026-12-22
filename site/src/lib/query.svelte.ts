import {
	createQuery,
	type CreateQueryOptions,
	type CreateQueryResult,
	type QueryKey,
} from '@tanstack/svelte-query';
import type { Readable } from 'svelte/store';

/**
 * Reactive-options createQuery that preserves the query's data and key
 * types. svelte-query v5 accepts an options value or a Svelte store, never
 * a factory function: passing a function makes it the options object, with
 * undefined key and queryFn (every query then rejects with
 * "Missing queryFn: 'undefined'"). The factory is therefore exposed as a
 * store that re-emits whenever its reactive dependencies change, which
 * gives pages reactive query keys (route params, upstream query data).
 */
export function reactiveQuery<T, TData = T, TQueryKey extends QueryKey = QueryKey>(
	factory: () => CreateQueryOptions<T, Error, TData, TQueryKey>
): CreateQueryResult<TData, Error> {
	const options: Readable<CreateQueryOptions<T, Error, TData, TQueryKey>> = {
		subscribe(run) {
			run(factory());
			return $effect.root(() => {
				$effect(() => {
					run(factory());
				});
			});
		}
	};
	const reactive = createQuery as unknown as (options: Readable<
		CreateQueryOptions<T, Error, TData, TQueryKey>
	>) => CreateQueryResult<TData, Error>;
	return reactive(options);
}
