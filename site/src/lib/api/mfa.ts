/**
 * Passkey, TOTP, and recovery-code actions (spec 10, "WebAuthn / passkeys and
 * MFA"). Plain async functions, not query factories: they are actions. The
 * wire shapes follow the delivered `crates/libredev-server/src/mfa` module,
 * which the wiring commit mounts over the current 503 stubs.
 *
 * CSRF note: the server requires `X-CSRF-Token` only for session-cookie
 * mutations. A pending-MFA session has no CSRF cookie by construction, so
 * requests that may run pending send the header only when one is readable.
 */

import { api, hasCsrfProof } from './client';
import type {
	MfaStatus,
	MfaVerifyResponse,
	Passkey,
	PasskeyAssertionRequest,
	PasskeyRegistrationFinishRequest,
	SessionTokenResponse,
	TotpEnrollment,
	WebauthnCeremony,
} from './types.gen';

/** `GET /auth/mfa/status`, readable by a full or pending-MFA session. */
export function getMfaStatus(): Promise<MfaStatus> {
	return api<MfaStatus>('/auth/mfa/status');
}

/** `POST /auth/mfa/enroll`: stage a TOTP seed (step-up gated). */
export function enrollTotp(): Promise<TotpEnrollment> {
	return api<TotpEnrollment>('/auth/mfa/enroll', { method: 'POST', noCsrf: !hasCsrfProof() });
}

/**
 * `POST /auth/mfa/verify` with a six-digit TOTP code or a recovery code. The
 * server branches on the code shape; the client just forwards what was typed.
 */
export function verifyMfaCode(code: string): Promise<MfaVerifyResponse> {
	return api<MfaVerifyResponse>('/auth/mfa/verify', {
		method: 'POST',
		body: { code },
		noCsrf: !hasCsrfProof(),
	});
}

/** `POST /auth/mfa/disable` removes TOTP and burns every recovery code. */
export function disableTotp(): Promise<void> {
	return api<void>('/auth/mfa/disable', { method: 'POST', noCsrf: !hasCsrfProof() });
}

/** `GET /auth/webauthn/passkeys`: the account's registered passkeys. */
export function listPasskeys(): Promise<Passkey[]> {
	return api<Passkey[]>('/auth/webauthn/passkeys');
}

/**
 * `POST /auth/webauthn/passkeys`: begin a registration ceremony. A stale
 * session answers `428` with a step-up challenge (see `withStepUpRetry`).
 */
export function beginPasskeyRegistration(): Promise<WebauthnCeremony> {
	return api<WebauthnCeremony>('/auth/webauthn/passkeys', {
		method: 'POST',
		noCsrf: !hasCsrfProof(),
	});
}

/** `POST /auth/webauthn/passkeys/finish`: verify the creation response. */
export function finishPasskeyRegistration(
	input: PasskeyRegistrationFinishRequest
): Promise<Passkey> {
	return api<Passkey>('/auth/webauthn/passkeys/finish', {
		method: 'POST',
		body: input,
		noCsrf: !hasCsrfProof(),
	});
}

/**
 * `DELETE /auth/webauthn/passkeys/{id}`. Factor removal steps up: a stale
 * session answers `428` with a step-up challenge, and callers replay through
 * `withStepUpRetry` exactly as for enrollment and `disableTotp` (see the
 * account-security page). The refused attempt leaves the passkey untouched.
 */
export function deletePasskey(id: string): Promise<void> {
	return api<void>(`/auth/webauthn/passkeys/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

/** `POST /auth/passkey/begin`: usernameless login assertion, public route. */
export function beginPasskeyLogin(): Promise<WebauthnCeremony> {
	return api<WebauthnCeremony>('/auth/passkey/begin', { method: 'POST' });
}

/** `POST /auth/passkey/finish`: mints the `passkey` session (public route). */
export function finishPasskeyLogin(input: PasskeyAssertionRequest): Promise<SessionTokenResponse> {
	return api<SessionTokenResponse>('/auth/passkey/finish', { method: 'POST', body: input });
}

/** `POST /auth/mfa/passkey/begin`: passkey as the pending-MFA second factor. */
export function beginPendingPasskeyMfa(): Promise<WebauthnCeremony> {
	return api<WebauthnCeremony>('/auth/mfa/passkey/begin', {
		method: 'POST',
		noCsrf: !hasCsrfProof(),
	});
}

/** `POST /auth/mfa/passkey/finish`: completes the pending session. */
export function finishPendingPasskeyMfa(
	input: PasskeyAssertionRequest
): Promise<SessionTokenResponse> {
	return api<SessionTokenResponse>('/auth/mfa/passkey/finish', {
		method: 'POST',
		body: input,
		noCsrf: !hasCsrfProof(),
	});
}
