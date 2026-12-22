import { API_BASE, ApiError } from './api/client';
import type { User } from './api/types.gen';

export interface GuardInput {
	user: unknown;
	pathname: string;
	search?: string;
	error?: unknown;
}

/** Redirect anonymous routes only without an error or with a confirmed HTTP 401. */
export function guardRedirect(input: GuardInput): string | null {
	if (input.user) return null;
	if (
		input.error !== undefined &&
		!(input.error instanceof ApiError && input.error.status === 401)
	) {
		return null;
	}
	const from = `${input.pathname}${input.search ?? ''}`;
	return `/login?redirect_uri=${encodeURIComponent(from)}`;
}

/** Resolve me and @me to the bootstrap username. */
export function resolveOwner(
	owner: string | undefined,
	user: Pick<User, 'username'> | null | undefined
): string {
	if (owner === 'me' || owner === '@me') return user?.username ?? '';
	return owner ?? '';
}

/** Accept local absolute login targets and default to /workspaces. */
export function loginRedirectTarget(searchParams: URLSearchParams): `/${string}` {
	const target = searchParams.get('redirect_uri');
	if (target && target.startsWith('/') && !target.startsWith('//')) {
		const resolved: `/${string}` = `/${target.slice(1)}`;
		// API endpoints are never a landing page. In particular a failed OIDC
		// sign-in can bounce back here as redirect_uri=/api/v1/auth/oidc/...,
		// and feeding that to oidcSignInHref wraps it one layer deeper per
		// click; refuse it and land on the default instead.
		if (resolved === API_BASE || resolved.startsWith(`${API_BASE}/`)) {
			return '/workspaces';
		}
		return resolved;
	}
	return '/workspaces';
}
