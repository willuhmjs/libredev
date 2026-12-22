import { describe, expect, it } from 'vitest';
import { ApiError } from '../api/client';
import {
	loginRequiresMfa,
	mfaRequiredFromError,
	normalizeRecoveryCode,
	normalizeTotpCode,
	oidcSignInHref,
	pendingFactorChoices,
	pendingMfaSearch,
	preferredPendingFactor,
	recoveryOutcomeAfterUse,
	showOidcSignIn,
	stepUpPasswordOutcome,
} from './mfa-flow';
import type { AuthMethods, MfaStatus } from '../api/types.gen';

function status(overrides: Partial<MfaStatus> = {}): MfaStatus {
	return {
		totp_enabled: false,
		totp_staged: false,
		passkeys: 0,
		recovery_codes_remaining: 0,
		require_mfa: null,
		passkey_only_when_enrolled: false,
		...overrides,
	};
}

describe('pending-MFA routing decision (spec 10)', () => {
	it('routes only on the explicit mfa_required marker', () => {
		expect(loginRequiresMfa({ session_token: 'ldv_at_x' })).toBe(false);
		expect(loginRequiresMfa({ mfa_required: true })).toBe(true);
		expect(loginRequiresMfa(undefined)).toBe(false);
	});

	it('also treats an MFA_REQUIRED error envelope as the gate', () => {
		expect(mfaRequiredFromError(new ApiError(401, { message: 'x', code: 'MFA_REQUIRED' }))).toBe(
			true
		);
		expect(mfaRequiredFromError(new ApiError(401, { message: 'x', code: 'UNAUTHORIZED' }))).toBe(
			false
		);
		expect(mfaRequiredFromError(new Error('offline'))).toBe(false);
	});

	it('routes a gated step-up password sign-in into the pending-MFA flow', () => {
		// Regression: the dialog must not complete the step-up on
		// `mfa_required` — that response is a pending session, not a
		// rotated one, and resuming the action would act unverified.
		expect(stepUpPasswordOutcome({ mfa_required: true }, '/@me/settings/security?a=1')).toEqual({
			kind: 'pending-mfa',
			search: '?redirect_uri=%2F%40me%2Fsettings%2Fsecurity%3Fa%3D1',
		});
	});

	it('completes the step-up only for an ungated sign-in', () => {
		expect(stepUpPasswordOutcome({ session_token: 'ldv_at_x' }, '/x')).toEqual({
			kind: 'complete',
		});
		expect(stepUpPasswordOutcome({ mfa_required: false }, '/x')).toEqual({ kind: 'complete' });
	});

	it('builds the pending-MFA redirect query with an encoded path', () => {
		expect(pendingMfaSearch('/auth/return?next=/a')).toBe(
			'?redirect_uri=%2Fauth%2Freturn%3Fnext%3D%2Fa'
		);
	});
});

describe('pending factor choices', () => {
	it('offers registered factors with recovery last', () => {
		const choices = pendingFactorChoices(
			status({ totp_enabled: true, passkeys: 2, recovery_codes_remaining: 8 })
		);
		expect(choices).toEqual(['passkey', 'totp', 'recovery']);
	});

	it('puts the deployment-required factor first', () => {
		expect(
			preferredPendingFactor(status({ totp_enabled: true, passkeys: 1, require_mfa: 'passkey' }))
		).toBe('passkey');
		expect(
			preferredPendingFactor(status({ totp_enabled: true, passkeys: 1, require_mfa: 'totp' }))
		).toBe('totp');
	});

	it('omits factors the account does not have', () => {
		expect(pendingFactorChoices(status({ recovery_codes_remaining: 3 }))).toEqual(['recovery']);
		expect(pendingFactorChoices(status({ totp_staged: true }))).toEqual(['totp']);
		expect(pendingFactorChoices(status())).toEqual([]);
		expect(preferredPendingFactor(undefined)).toBeNull();
	});
});

describe('code normalizers', () => {
	it('accepts six digits with separators', () => {
		expect(normalizeTotpCode(' 123456 ')).toBe('123456');
		expect(normalizeTotpCode('123 456')).toBe('123456');
		expect(normalizeTotpCode('12345')).toBeNull();
		expect(normalizeTotpCode('12345x')).toBeNull();
	});

	it('normalizes the XXXXX-XXXXX-XXXXX recovery shape to the bare form', () => {
		// The server's recovery::normalize strips separators and uppercases;
		// the dash groups are display-only (formatRecoveryCode adds them).
		expect(normalizeRecoveryCode('abcde-fghjk-mnpqr')).toBe('ABCDEFGHJKMNPQR');
		expect(normalizeRecoveryCode('abcde fghjk mnpqr')).toBe('ABCDEFGHJKMNPQR');
		expect(normalizeRecoveryCode('short')).toBeNull();
	});
});

describe('recovery single-use state', () => {
	it('decrements the remaining count when no fresh set was minted', () => {
		expect(recoveryOutcomeAfterUse(7, {})).toEqual({ remaining: 6, freshlyIssued: null });
		expect(recoveryOutcomeAfterUse(0, {})).toEqual({ remaining: 0, freshlyIssued: null });
	});

	it('shows the freshly minted set when completing a staged enrollment', () => {
		const codes = ['AAAAA-BBBBB-CCCCC', 'DDDDD-EEEEE-FFFFF'];
		expect(recoveryOutcomeAfterUse(1, { recovery_codes: codes })).toEqual({
			remaining: 2,
			freshlyIssued: codes,
		});
	});
});

describe('OIDC sign-in visibility', () => {
	const methods = (overrides: Partial<AuthMethods> = {}): AuthMethods => ({
		password: true,
		oidc: false,
		mfa: false,
		device_flow: false,
		...overrides,
	});

	it('shows the button only when the control plane reports OIDC', () => {
		expect(showOidcSignIn(methods({ oidc: true }))).toBe(true);
		expect(showOidcSignIn(methods())).toBe(false);
		expect(showOidcSignIn(undefined)).toBe(false);
	});

	it('builds a top-level navigation href with a sanitized redirect', () => {
		expect(oidcSignInHref('/@me/settings')).toBe(
			'/api/v1/auth/oidc/login?redirect=%2F%40me%2Fsettings'
		);
	});
});
