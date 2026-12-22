import { SvelteSet } from 'svelte/reactivity';
import { writable } from 'svelte/store';
import { ApiError } from '../api/client';
import type { StepUpChallenge } from '../api/client';

/**
 * Session store: the client-side mirror of the session's `auth_method` and
 * `amr` bits (spec 10: `pwd`, `otp`, `webauthn`, `mfa`), plus the single
 * step-up entry point the rest of the app calls.
 *
 * The API does not expose `amr` on `GET /users/me`, so this mirror is
 * best-effort per page lifetime: it records how the browser authenticated.
 * The server stays authoritative; the store only pre-positions the UI, and
 * every step-up requirement ultimately arrives as a `428` envelope that
 * `withStepUpRetry` turns into the re-authentication modal.
 */

/** Spec-10 `amr` bits as the client names them. */
export type AmrBit = 'pwd' | 'otp' | 'webauthn' | 'mfa';

/** Session `auth_method` values the browser can produce. */
export type SessionAuthMethod = 'password' | 'oidc' | 'passkey' | 'token';

/** Spec 10: step-up proofs are fresh for at most 10 minutes. */
export const STEP_UP_WINDOW_MS = 600_000;

export interface SessionState {
	authMethod: SessionAuthMethod | null;
	amr: AmrBit[];
	/** Epoch ms of the last first-factor proof made in this page lifetime. */
	lastPrimaryProofAt: number | null;
}

const INITIAL: SessionState = { authMethod: null, amr: [], lastPrimaryProofAt: null };

export const sessionState = writable<SessionState>(INITIAL);

/** Record a completed sign-in (password, passkey, or one-time code). */
export function recordSignIn(method: SessionAuthMethod, amr: AmrBit[]): void {
	sessionState.set({
		authMethod: method,
		amr: [...new SvelteSet(amr)],
		lastPrimaryProofAt: Date.now(),
	});
}

/** Add proof bits after the fact (MFA completion, step-up re-entry). */
export function recordFactorProof(...bits: AmrBit[]): void {
	sessionState.update((state) => ({
		...state,
		amr: [...new SvelteSet([...state.amr, ...bits])],
		lastPrimaryProofAt: Date.now(),
	}));
}

export function clearSession(): void {
	sessionState.set(INITIAL);
}

/** Pure gate mirroring the server's `fresh_primary_proof` (spec 10). */
export function hasFreshPrimary(state: SessionState, now: number = Date.now()): boolean {
	if (state.lastPrimaryProofAt === null) return false;
	const age = now - state.lastPrimaryProofAt;
	if (age < 0 || age > STEP_UP_WINDOW_MS) return false;
	return (
		state.amr.includes('pwd') ||
		state.amr.includes('otp') ||
		state.amr.includes('webauthn') ||
		state.authMethod === 'oidc'
	);
}

/** The 428-with-challenge shape this lane defined as the step-up contract. */
export function requiresStepUp(error: unknown): StepUpChallenge | null {
	return error instanceof ApiError && error.status === 428 && error.challenge
		? error.challenge
		: null;
}

/** Set while the re-authentication modal is open; the dialog renders it. */
export const stepUpChallenge = writable<StepUpChallenge | null>(null);

interface PendingResolution {
	resolve: () => void;
	reject: (error: unknown) => void;
}

let pending: PendingResolution | null = null;

export function beginStepUp(challenge: StepUpChallenge, cause: unknown): Promise<void> {
	pending?.reject(cause);
	stepUpChallenge.set(challenge);
	return new Promise<void>((resolve, reject) => {
		pending = { resolve, reject };
	});
}

/** Called by the modal after a fresh first factor was proven. */
export function completeStepUp(): void {
	const resolution = pending;
	pending = null;
	stepUpChallenge.set(null);
	resolution?.resolve();
}

/** Called when the user abandons the modal; the original 428 surfaces. */
export function cancelStepUp(): void {
	const resolution = pending;
	pending = null;
	stepUpChallenge.set(null);
	resolution?.reject(
		new ApiError(428, {
			message: 'Re-authentication was cancelled.',
			code: 'STEP_UP_CANCELLED',
		})
	);
}

/**
 * Run an action, and when the API answers `428 Precondition Required` with a
 * step-up challenge (token creation, password change, factor enrollment),
 * open the central re-authentication modal and replay the action once after
 * the user proves the first factor. Every step-up-aware call site goes
 * through here.
 */
export async function withStepUpRetry<T>(action: () => Promise<T>): Promise<T> {
	try {
		return await action();
	} catch (error) {
		const challenge = requiresStepUp(error);
		if (!challenge) throw error;
		await beginStepUp(challenge, error);
		return await action();
	}
}
