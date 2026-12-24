/**
 * Query factories for the Agent Firewall reads. Keys embed the organization
 * id so switching organizations refetches from scratch. The decision trail
 * itself is not cached here: cursor-paged timeline loading mutates an
 * appended row list owned by `firewall-timeline.ts`, not a query cache.
 */

import { queryOptions } from '@tanstack/svelte-query';
import { getFirewallPolicy, getFirewallPolicyVersions, listNetworkSessions } from '../firewall';

export const firewallKeys = {
	all: ['firewall'] as const,
	policy: (organizationId: string) => [...firewallKeys.all, 'policy', organizationId] as const,
	versions: (organizationId: string) => [...firewallKeys.all, 'versions', organizationId] as const,
	sessions: (organizationId: string) => [...firewallKeys.all, 'sessions', organizationId] as const,
};

/** The live policy (403 without `agent_firewall/read`: callers degrade). */
export const firewallPolicyQueryOptions = (organizationId: string | undefined) =>
	queryOptions({
		queryKey: firewallKeys.policy(organizationId ?? ''),
		queryFn: () => getFirewallPolicy(organizationId ?? ''),
		enabled: Boolean(organizationId),
		staleTime: 30_000,
		retry: 0,
	});

/** Publish history, newest first; only fetched while the disclosure is open. */
export const firewallPolicyVersionsQueryOptions = (
	organizationId: string | undefined,
	enabled = true
) =>
	queryOptions({
		queryKey: firewallKeys.versions(organizationId ?? ''),
		queryFn: () => getFirewallPolicyVersions(organizationId ?? ''),
		enabled: Boolean(organizationId) && enabled,
		staleTime: 60_000,
		retry: 0,
	});

/** Lazily created network sessions, newest first. */
export const networkSessionsQueryOptions = (organizationId: string | undefined) =>
	queryOptions({
		queryKey: firewallKeys.sessions(organizationId ?? ''),
		queryFn: () => listNetworkSessions(organizationId ?? ''),
		enabled: Boolean(organizationId),
		staleTime: 15_000,
		retry: 0,
	});
