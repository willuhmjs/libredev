/**
 * Password and one-time-passcode endpoints (spec 10 authn surface). Kept out
 * of the query factories so they stay plain async functions: they are
 * actions, not cached reads.
 */

import { api, hasCsrfProof } from './client';

export interface OidcConversionResponse {
	state: string;
	expires_at: string;
	login_url: string;
	user_id: string;
	admin_initiated: boolean;
}

export interface GithubConversionResponse {
	state: string;
	expires_at: string;
	login_url: string;
	user_id: string;
	admin_initiated: boolean;
}

/**
 * `PUT /users/me/password`. A successful change revokes every session, so
 * callers must send the user back to sign-in afterwards.
 */
export function changePassword(oldPassword: string, newPassword: string): Promise<void> {
	return api<void>('/users/me/password', {
		method: 'PUT',
		body: { old_password: oldPassword, new_password: newPassword },
	});
}

/**
 * Start a five-minute OIDC account-linking flow. The response's same-origin
 * `login_url` must be used for the browser redirect; the signed cookie is
 * HttpOnly and is completed only by the verified OIDC callback.
 */
export function beginOidcConversion(
	password: string,
	redirect?: string
): Promise<OidcConversionResponse> {
	return api<OidcConversionResponse>('/users/me/oidc/convert', {
		method: 'POST',
		body: { password, redirect },
		// A bearer-token CLI has no CSRF cookie. Browser cookie sessions still
		// send the double-submit proof whenever one is available.
		noCsrf: !hasCsrfProof(),
	});
}

/**
 * Start the five-minute GitHub account-linking flow. The returned same-origin
 * URL must be navigated to by a browser so the HttpOnly conversion and flow
 * cookies survive GitHub's redirect and callback. `user` is `me` for the normal
 * password-proved action; an owner recovery caller may supply another user id
 * or username and omit `password` (the server still requires both owner RBAC
 * checks). Bearer-only CLI clients must not attempt this browser flow.
 */
export function beginGithubConversion(
	password: string | undefined,
	redirect?: string,
	user = 'me'
): Promise<GithubConversionResponse> {
	return api<GithubConversionResponse>(`/users/${encodeURIComponent(user)}/github/convert`, {
		method: 'POST',
		body: { password, redirect },
		noCsrf: !hasCsrfProof(),
	});
}

/**
 * `POST /auth/otp/request`. Answers 204 whether or not the account exists;
 * the response shape must not reveal which.
 */
export function requestOneTimePasscode(email: string): Promise<void> {
	return api<void>('/auth/otp/request', { method: 'POST', body: { email } });
}

/** `POST /auth/otp/change-password` redeems a passcode for a new password. */
export function redeemOneTimePasscode(input: {
	email: string;
	otp: string;
	password: string;
}): Promise<void> {
	return api<void>('/auth/otp/change-password', { method: 'POST', body: input });
}
