import { queryOptions } from '@tanstack/svelte-query';
import { api, hasCsrfProof } from '../client';
import type {
	AuthMethods,
	AuthorizationCheck,
	AuthorizationResult,
	BootstrapRequest,
	BootstrapResponse,
	LoginResponse,
	User,
} from '../types.gen';

export const authKeys = {
	all: ['auth'] as const,
	me: () => [...authKeys.all, 'me'] as const,
	methods: () => [...authKeys.all, 'methods'] as const,
	check: (check: AuthorizationCheck) => [...authKeys.all, 'check', check] as const,
};

export const meQueryOptions = () =>
	queryOptions({
		queryKey: authKeys.me(),
		queryFn: () => api<User>('/users/me'),
		staleTime: 60_000,
		retry: 0,
	});

export const authMethodsQueryOptions = () =>
	queryOptions({
		queryKey: authKeys.methods(),
		queryFn: () => api<AuthMethods>('/auth/methods'),
		staleTime: 300_000,
		retry: 0,
	});

/**
 * POST /authorization/check, the authcheck replacement (spec 02).
 *
 * The frozen generated type names the fields `{ action, resource }`, while
 * the pinned server contract (authorization/api.rs, tests/authorization.rs)
 * accepts `{ action, resource_type }` and answers `{ allow, reason }`.
 * Translate at this boundary; the app keeps the generated AuthorizationResult.
 */
export const authorizationCheckQueryOptions = (check: AuthorizationCheck, enabled = true) =>
	queryOptions({
		queryKey: authKeys.check(check),
		queryFn: async (): Promise<AuthorizationResult> => {
			const answer = await api<{ allow: boolean; reason?: string }>('/authorization/check', {
				method: 'POST',
				body: { action: check.action, resource_type: check.resource },
			});
			return { allowed: answer.allow, reason: answer.reason };
		},
		enabled,
		staleTime: 60_000,
		retry: 0,
	});

export function login(email: string, password: string): Promise<LoginResponse> {
	return api<LoginResponse>('/auth/session', {
		method: 'POST',
		body: { email, password },
		// A signed-in visitor posting this route (step-up password re-entry)
		// rides the session cookie, which makes it a cookie-authenticated
		// mutation server-side; send the proof whenever a CSRF cookie exists.
		noCsrf: !hasCsrfProof(),
	});
}

/**
 * `POST /auth/session` with a single-use `ldv_ot_` login code (spec 10
 * "Account recovery": codes printed by `libredev server create-admin-user`
 * or an admin reset). The code replaces the email/password pair.
 */
export function loginWithOneTimeCode(code: string): Promise<LoginResponse> {
	return api<LoginResponse>('/auth/session', {
		method: 'POST',
		body: { one_time_code: code },
		noCsrf: !hasCsrfProof(),
	});
}

export function logout(): Promise<void> {
	return api('/auth/session', { method: 'DELETE' });
}

/** First-run bootstrap creates the initial administrator and session. */
export function bootstrap(input: BootstrapRequest): Promise<BootstrapResponse> {
	return api<BootstrapResponse>('/bootstrap', {
		method: 'POST',
		body: input,
		noCsrf: true,
	});
}
