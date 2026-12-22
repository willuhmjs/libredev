import { afterEach, describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import { ApiError } from '../api/client';
import type { StepUpChallenge } from '../api/client';
import {
	STEP_UP_WINDOW_MS,
	cancelStepUp,
	clearSession,
	completeStepUp,
	hasFreshPrimary,
	recordFactorProof,
	recordSignIn,
	requiresStepUp,
	sessionState,
	stepUpChallenge,
	withStepUpRetry,
} from './session.svelte';
import type { SessionState } from './session.svelte';

const CHALLENGE: StepUpChallenge = {
	reason: 'passkey_enrollment',
	methods: ['password', 'totp'],
	max_age_secs: 600,
};

function stepUpError(): ApiError {
	return new ApiError(428, {
		message: 'Re-authenticate to register a passkey; your last sign-in is too old.',
		code: 'PRECONDITION_REQUIRED',
		challenge: CHALLENGE,
	});
}

const BASE_TIME = new Date('2026-12-19T12:00:00Z').getTime();

function state(overrides: Partial<SessionState> = {}): SessionState {
	return { authMethod: 'password', amr: ['pwd'], lastPrimaryProofAt: BASE_TIME, ...overrides };
}

afterEach(() => {
	cancelStepUp();
	clearSession();
	vi.useRealTimers();
});

describe('amr mirror (spec 10 bits)', () => {
	it('fresh password, otp, and webauthn proofs satisfy the window', () => {
		vi.useFakeTimers();
		vi.setSystemTime(BASE_TIME);
		for (const amr of [['pwd'], ['otp'], ['webauthn'], ['pwd', 'otp']] as const) {
			expect(hasFreshPrimary(state({ amr: [...amr] }), BASE_TIME + 1000)).toBe(true);
		}
	});

	it('refuses stale or future proofs and sessions without a primary', () => {
		expect(hasFreshPrimary(state(), BASE_TIME + STEP_UP_WINDOW_MS + 1)).toBe(false);
		expect(hasFreshPrimary(state(), BASE_TIME - 1)).toBe(false);
		expect(hasFreshPrimary(state({ amr: ['mfa'], authMethod: 'token' }), BASE_TIME)).toBe(false);
		expect(hasFreshPrimary(state({ lastPrimaryProofAt: null }), BASE_TIME)).toBe(false);
	});

	it('treats an OIDC-mirrored session as its own proof', () => {
		expect(
			hasFreshPrimary(
				state({ authMethod: 'oidc', amr: [], lastPrimaryProofAt: BASE_TIME }),
				BASE_TIME
			)
		).toBe(true);
	});

	it('records sign-ins and merges later factor proofs', () => {
		vi.useFakeTimers();
		vi.setSystemTime(BASE_TIME);
		recordSignIn('passkey', ['webauthn', 'mfa']);
		let current = get(sessionState);
		expect(current.authMethod).toBe('passkey');
		expect(current.amr).toEqual(['webauthn', 'mfa']);

		vi.setSystemTime(BASE_TIME + 60_000);
		recordFactorProof('otp');
		current = get(sessionState);
		expect(new Set(current.amr)).toEqual(new Set(['webauthn', 'mfa', 'otp']));
		expect(current.lastPrimaryProofAt).toBe(BASE_TIME + 60_000);
		expect(hasFreshPrimary(current, BASE_TIME + 60_001)).toBe(true);
	});
});

describe('step-up contract (428 with challenge)', () => {
	it('recognizes only the 428-with-challenge shape', () => {
		expect(requiresStepUp(stepUpError())).toEqual(CHALLENGE);
		expect(requiresStepUp(new ApiError(428, { message: 'no challenge' }))).toBeNull();
		expect(requiresStepUp(new ApiError(403, { message: 'x', challenge: CHALLENGE }))).toBeNull();
		expect(requiresStepUp(new Error('offline'))).toBeNull();
	});

	it('passes clean actions through without touching the modal', async () => {
		await expect(withStepUpRetry(async () => 'ok')).resolves.toBe('ok');
		expect(get(stepUpChallenge)).toBeNull();
	});

	it('opens the modal on 428 and replays the action once after proof', async () => {
		let calls = 0;
		const action = async () => {
			calls += 1;
			if (calls === 1) throw stepUpError();
			return 'done';
		};

		const attempt = withStepUpRetry(action);
		await vi.waitFor(() => expect(get(stepUpChallenge)).toEqual(CHALLENGE));
		completeStepUp();

		await expect(attempt).resolves.toBe('done');
		expect(calls).toBe(2);
		expect(get(stepUpChallenge)).toBeNull();
	});

	it('surfaces the cancellation when the user abandons the modal', async () => {
		const action = vi.fn(async () => {
			throw stepUpError();
		});
		const attempt = withStepUpRetry(action);
		await vi.waitFor(() => expect(get(stepUpChallenge)).toEqual(CHALLENGE));
		cancelStepUp();

		await expect(attempt).rejects.toMatchObject({ code: 'STEP_UP_CANCELLED' });
		expect(action).toHaveBeenCalledTimes(1);
	});

	it('rethrows unrelated failures without opening the modal', async () => {
		const failure = new ApiError(500, { message: 'boom' });
		await expect(
			withStepUpRetry(async () => {
				throw failure;
			})
		).rejects.toBe(failure);
		expect(get(stepUpChallenge)).toBeNull();
	});
});
