/**
 * Query factory for the external-agent install credential
 * (`$lib/api/external-agents`). The credential is fetched lazily — the
 * panel only asks when it is open with a selected agent — with `retry: 0`
 * because access refusals are terminal 404s and configuration errors should
 * not be hammered automatically. It is never prefetched for callers who might
 * not hold `connect`; non-404 errors can be retried explicitly by the panel.
 */

import { queryOptions } from '@tanstack/svelte-query';
import { getExternalAgentCredentials, type ExternalAgentCredentials } from '../external-agents';

export const externalAgentKeys = {
	all: ['external-agent'] as const,
	credentials: (workspaceId: string, agentName: string) =>
		[...externalAgentKeys.all, 'credentials', workspaceId, agentName] as const,
};

export function externalAgentCredentialsQueryOptions(
	workspaceId: string | undefined,
	agentName: string | undefined,
	enabled: boolean
) {
	return queryOptions<ExternalAgentCredentials>({
		queryKey: externalAgentKeys.credentials(workspaceId ?? '', agentName ?? ''),
		queryFn: () => getExternalAgentCredentials(workspaceId ?? '', agentName ?? ''),
		enabled: Boolean(workspaceId && agentName && enabled),
		retry: 0,
		staleTime: 0,
	});
}
