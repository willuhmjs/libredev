/**
 * Password and one-time-passcode endpoints (spec 10 authn surface). Kept out
 * of the query factories so they stay plain async functions: they are
 * actions, not cached reads.
 */

import { api } from './client';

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
