import { queryOptions } from '@tanstack/svelte-query';
import { getCoordinatorDebugSnapshot } from '../coordinator';

export const coordinatorKeys = {
	all: ['coordinator-debug'] as const,
	snapshot: () => [...coordinatorKeys.all, 'snapshot'] as const,
};

/** A point-in-time operator read, not a cached topology feed. Automatic retries
 * are disabled so 403 and 503 states remain visible instead of being hidden. */
export const coordinatorSnapshotQueryOptions = (enabled = true) =>
	queryOptions({
		queryKey: coordinatorKeys.snapshot(),
		queryFn: getCoordinatorDebugSnapshot,
		enabled,
		staleTime: 15_000,
		retry: 0,
	});
