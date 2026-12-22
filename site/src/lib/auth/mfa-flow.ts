/**
 * Pure auth-flow decisions for the login and `/auth/mfa` screens (spec 10).
 * Kept free of Svelte and DOM imports so the routing decisions and code
 * normalizers are testable in the plain node test environment.
 */

import { API_BASE, ApiError } from '../api/client';
import type { AuthMethods, LoginResponse, MfaStatus, MfaVerifyResponse } from '../api/types.gen';

/** The second factors a pending sign-in can finish with. */
export type PendingFactor = 'totp' | 'passkey' | 'recovery';

/**
 * Whether a successful `POST /auth/session` response requires the browser to
 * continue at `/auth/mfa` (spec 10 pending-MFA gate; the `mfa_required`
 * field is the minimal superset agreed with the delivered MFA module).
 */
export function loginRequiresMfa(response: LoginResponse | null | undefined): boolean {
	return response?.mfa_required === true;
}

/** Same decision when the server reports the gate as an error envelope. */
export function mfaRequiredFromError(error: unknown): boolean {
	return error instanceof ApiError && error.code === 'MFA_REQUIRED';
}

/**
 * Which factors the pending screen should offer, most preferred first: the
 * deployment-required factor, then any registered factor, recovery last
 * (spec 10: recovery codes are single-use and complete the same gate).
 */
export function pendingFactorChoices(status: MfaStatus | null | undefined): PendingFactor[] {
	if (!status) return [];
	const canTotp = status.totp_enabled || status.totp_staged;
	const canPasskey = status.passkeys > 0;
	const choices: PendingFactor[] = [];
	if (status.require_mfa === 'passkey' && canPasskey) choices.push('passkey');
	if (status.require_mfa === 'totp' && canTotp) choices.push('totp');
	if (canPasskey && !choices.includes('passkey')) choices.push('passkey');
	if (canTotp && !choices.includes('totp')) choices.push('totp');
	if (status.recovery_codes_remaining > 0) choices.push('recovery');
	return choices;
}

/** The factor the pending screen shows first, or `null` when none exists. */
export function preferredPendingFactor(status: MfaStatus | null | undefined): PendingFactor | null {
	return pendingFactorChoices(status)[0] ?? null;
}

/** Six-digit authenticator code, tolerating separators and padding spaces. */
export function normalizeTotpCode(input: string): string | null {
	const digits = input.replace(/[\s-]/g, '');
	return /^\d{6}$/.test(digits) ? digits : null;
}

/** Recovery codes arrive as `XXXXX-XXXXX-XXXXX` over an unambiguous alphabet. */
export function normalizeRecoveryCode(input: string): string | null {
	const cleaned = input.replace(/[\s-]/g, '').toUpperCase();
	return /^[A-Z2-9]{15}$/.test(cleaned) ? cleaned : null;
}

/** Display form for a normalized recovery code. */
export function formatRecoveryCode(normalized: string): string {
	return normalized.replace(/(.{5})(?=.)/g, '$1-');
}

/**
 * The recovery-code screen state after one code is spent (spec 10: a used
 * code is consumed atomically; completing a staged enrollment mints a fresh
 * full set). Remaining counts come from the server, never from client math
 * beyond the one consumed code.
 */
export function recoveryOutcomeAfterUse(
	remainingBefore: number,
	response: MfaVerifyResponse
): { remaining: number; freshlyIssued: string[] | null } {
	if (response.recovery_codes && response.recovery_codes.length > 0) {
		return { remaining: response.recovery_codes.length, freshlyIssued: response.recovery_codes };
	}
	return { remaining: Math.max(remainingBefore - 1, 0), freshlyIssued: null };
}

/** OIDC is offered only when the control plane reports it as configured. */
export function showOidcSignIn(methods: AuthMethods | null | undefined): boolean {
	return methods?.oidc === true;
}

/**
 * Query string for the pending-MFA screen that resumes at `redirectPath`
 * after the gate completes (the screen reads `redirect_uri`).
 */
export function pendingMfaSearch(redirectPath: string): string {
	return `?redirect_uri=${encodeURIComponent(redirectPath)}`;
}

/** What the step-up dialog does after a password re-entry succeeds. */
export type StepUpPasswordOutcome = { kind: 'complete' } | { kind: 'pending-mfa'; search: string };

/**
 * The step-up dialog's password branch re-authenticates with
 * `POST /auth/session`. Under a `--require-mfa` policy that login is gated:
 * it answers 201 + `mfa_required` with a *pending* session, not a full one.
 * Treating that as a completed step-up would resume the waiting action with
 * no rotated session at all; the honest outcome is to hand the browser to
 * the pending-MFA flow, which returns to `redirectPath` once verified.
 */
export function stepUpPasswordOutcome(
	response: LoginResponse | null | undefined,
	redirectPath: string
): StepUpPasswordOutcome {
	if (loginRequiresMfa(response)) {
		return { kind: 'pending-mfa', search: pendingMfaSearch(redirectPath) };
	}
	return { kind: 'complete' };
}

/**
 * The OIDC entry point is a top-level browser navigation (the server answers
 * with a redirect to the identity provider), so it is an `<a href>`, never a
 * fetch call. The server sanitizes `redirect` to a same-site path.
 */
export function oidcSignInHref(redirectPath: string): string {
	return `${API_BASE}/auth/oidc/login?redirect=${encodeURIComponent(redirectPath)}`;
}
