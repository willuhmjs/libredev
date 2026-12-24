/**
 * Pure logic behind the user administration pages (spec 02 users surface).
 *
 * The client rules here mirror the server validators in
 * `crates/libredev-server/src/users/mod.rs` (`validate_username`,
 * `validate_email`, the 100-character name cap, the owner/self lifecycle
 * protections). They exist to fail fast in the form; the server stays the
 * authority and its messages win whenever both could speak.
 */

import { ApiError } from './api/client';
import type { AssignableRole } from './api/users';
import type { User } from './api/types.gen';

/** Mirrors the server's `validate_username`: 1-64 chars of `[A-Za-z0-9_-]`. */
export const USERNAME_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;

/** Returns a human message for an invalid username, or `null` when valid. */
export function validateUsername(value: string): string | null {
	const username = value.trim();
	if (!username) return 'Username is required.';
	if (!USERNAME_PATTERN.test(username)) {
		return 'Username must be 1-64 characters of letters, digits, "_" or "-".';
	}
	return null;
}

/**
 * Mirrors the server's `validate_email`: one `@`, no whitespace, at most
 * 254 characters.
 */
export function validateEmail(value: string): string | null {
	const email = value.trim();
	if (!email) return 'Email is required.';
	const atCount = [...email].filter((char) => char === '@').length;
	if (atCount !== 1 || email.length > 254 || /\s/.test(email)) {
		return 'Enter a valid email address.';
	}
	return null;
}

/** The server caps `users.name` at 100 characters. */
export function validateDisplayName(value: string): string | null {
	if ([...value.trim()].length > 100) return 'Full name must be at most 100 characters.';
	return null;
}

/** The server's `MAX_PASSWORD_LEN` cap; the entropy floor stays server-side. */
export const MAX_PASSWORD_LENGTH = 64;

/**
 * Shape check for a new password (presence plus the length cap). The
 * authoritative strength policy (52-bit entropy floor) is the server's; the
 * UI says so instead of pretending to measure entropy.
 */
export function validateNewPassword(value: string): string | null {
	if (!value) return 'Password is required.';
	if (value.length > MAX_PASSWORD_LENGTH) {
		return `Password must be at most ${MAX_PASSWORD_LENGTH} characters.`;
	}
	return null;
}

/** Two entries must match for the reset form to submit. */
export function validatePasswordConfirm(password: string, confirm: string): string | null {
	if (password !== confirm) return 'The passwords do not match.';
	return null;
}

/**
 * Site-scope rows of the role catalog — the set `PUT /users/{user}/roles`
 * accepts (`roles.organization_id IS NULL` server-side).
 */
export function siteRoles(catalog: AssignableRole[] | undefined): AssignableRole[] {
	return (catalog ?? []).filter((role) => role.organization_id === null);
}

/** The site role names currently held by a user payload. */
export function heldSiteRoleNames(user: Pick<User, 'roles'> | null | undefined): string[] {
	return (user?.roles ?? [])
		.filter((role) => role.organization_id === null)
		.map((role) => role.name);
}

/** True when both payloads denote the same account. */
export function isSelf(
	me: Pick<User, 'id'> | null | undefined,
	user: Pick<User, 'id'> | null | undefined
): boolean {
	return Boolean(me && user && me.id === user.id);
}

/** True when the user holds the site-scope `owner` role (mirrors `has_site_owner_role`). */
export function holdsSiteOwnerRole(user: Pick<User, 'roles'> | null | undefined): boolean {
	return (user?.roles ?? []).some(
		(role) => role.organization_id === null && role.name.toLowerCase() === 'owner'
	);
}

/**
 * Whether the suspend affordance applies to `user` (Coder's lifecycle UX
 * hides it, not greys it). The server independently refuses self-suspension
 * and suspending a site-owner holder with a 400 on the `status` field.
 */
export function canSuspend(
	me: Pick<User, 'id'> | null | undefined,
	user: Pick<User, 'id' | 'status' | 'roles' | 'is_service_account'> | null | undefined
): boolean {
	if (!user || isSelf(me, user)) return false;
	// Machine principals are admin-managed and must remain disableable even
	// when they hold a powerful site role; the human-owner guard does not
	// apply to them.
	if (!user.is_service_account && holdsSiteOwnerRole(user)) return false;
	return user.status !== 'suspended';
}

/** Whether the activate affordance applies to `user`. */
export function canActivate(user: Pick<User, 'status'> | null | undefined): boolean {
	return Boolean(user && user.status !== 'active');
}

/** Whether the delete affordance applies (the server 403s self-delete). */
export function canDelete(
	me: Pick<User, 'id'> | null | undefined,
	user: Pick<User, 'id'> | null | undefined
): boolean {
	return Boolean(user) && !isSelf(me, user);
}

/**
 * Extract the first field-level validation message from a spec-17 envelope,
 * e.g. `"username: must be 1-64 characters..."`. Returns `null` when the
 * error carries no validations.
 */
export function validationMessage(error: unknown): string | null {
	if (!(error instanceof ApiError)) return null;
	const field = error.validations?.[0];
	return field ? `${field.field}: ${field.detail}` : null;
}

/** True for the spec-17 forbidden envelope (RBAC denial, wrong current password). */
export function isForbidden(error: unknown): boolean {
	return error instanceof ApiError && error.status === 403;
}

/** True for the duplicate-field conflict (409 on username/email). */
export function isDuplicateConflict(error: unknown): boolean {
	return error instanceof ApiError && error.status === 409;
}

/**
 * The server sentence when the envelope actually carried one. `ApiError`
 * synthesizes `"Request failed with status N"` for message-less bodies; that
 * generic string is not worth showing over a purpose-built client fallback.
 */
function serverMessage(error: ApiError): string | null {
	const generic = `Request failed with status ${error.status}`;
	return error.message && error.message !== generic ? error.message : null;
}

/**
 * Turn a mutation failure into one honest sentence for a user-admin action.
 * Server text always wins; the client only fills gaps (validation fields)
 * and annotates known shapes (403 permission denials, 409 duplicates).
 */
export function adminActionError(error: unknown, fallback: string): string {
	if (error instanceof ApiError) {
		const validation = validationMessage(error);
		if (validation) return validation;
		if (error.status === 403 || error.status === 409) {
			return serverMessage(error) ?? fallback;
		}
		return error.message || fallback;
	}
	return error instanceof Error && error.message ? error.message : fallback;
}

const PASSWORD_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+';

/** The character set `generateInitialPassword` draws from (exported for tests). */
export const INITIAL_PASSWORD_ALPHABET = PASSWORD_ALPHABET;

/**
 * Generate a 24-character random password for the admin reset dialog
 * (Coder's flow: generate, show once, copy). 24 draws from a 64-char
 * alphabet carry 144 bits, far above the server's 52-bit entropy floor.
 * `random` is injectable for tests and defaults to WebCrypto.
 */
export function generateInitialPassword(random?: (byteCount: number) => Uint8Array): string {
	const fill =
		random ??
		((count: number) => {
			const bytes = new Uint8Array(count);
			globalThis.crypto.getRandomValues(bytes);
			return bytes;
		});
	const bytes = fill(24);
	let password = '';
	for (const byte of bytes) password += PASSWORD_ALPHABET[byte % PASSWORD_ALPHABET.length];
	return password;
}

/** A short label used in confirmation copy and denial messages. */
export function userDisplayName(user: Pick<User, 'username' | 'name'>): string {
	return user.name ? `${user.name} (@${user.username})` : `@${user.username}`;
}

/** Clear directory label for human and non-interactive machine principals. */
export function accountLabel(user: Pick<User, 'is_service_account'>): string {
	return user.is_service_account ? 'Service account' : 'User';
}
