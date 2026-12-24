import { queryOptions } from '@tanstack/svelte-query';
import { getWebpushConfig } from '../../webpush';

export const webpushKeys = {
	all: ['notifications'] as const,
	config: [...['notifications'], 'webpush'] as const,
};

export const webpushConfigQueryOptions = () =>
	queryOptions({
		queryKey: webpushKeys.config,
		queryFn: getWebpushConfig,
		staleTime: 30_000,
		retry: 0,
	});
