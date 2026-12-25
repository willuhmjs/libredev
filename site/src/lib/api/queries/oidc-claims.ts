import { queryOptions } from '@tanstack/svelte-query';
import { getMyOidcClaims, getUserOidcClaims } from '../oidc-claims';

export const oidcClaimsKeys = {
	all: ['oidc-claims'] as const,
	me: () => [...oidcClaimsKeys.all, 'me'] as const,
	user: (user: string) => [...oidcClaimsKeys.all, 'user', user] as const,
};

/**
 * `GET /users/me/oidc-claims`; the fixed owner route never accepts another
 * user's identifier. The security page enables it only when OIDC is offered.
 */
export const myOidcClaimsQueryOptions = (enabled = true) =>
	queryOptions({
		queryKey: oidcClaimsKeys.me(),
		queryFn: getMyOidcClaims,
		enabled,
		staleTime: 30_000,
		retry: 0,
	});

/** Target-user claims are keyed by id so navigation between admin users cannot
 * reuse another account's response. The server remains the RBAC authority. */
export const userOidcClaimsQueryOptions = (user: string, enabled = true) =>
	queryOptions({
		queryKey: oidcClaimsKeys.user(user),
		queryFn: () => getUserOidcClaims(user),
		enabled,
		staleTime: 30_000,
		retry: 0,
	});
