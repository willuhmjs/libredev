import { queryOptions } from '@tanstack/svelte-query';
import { getMyOidcClaims } from '../oidc-claims';

export const oidcClaimsKeys = {
	all: ['oidc-claims'] as const,
	me: () => [...oidcClaimsKeys.all, 'me'] as const,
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
