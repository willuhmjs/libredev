import { queryOptions } from '@tanstack/svelte-query';
import { getMfaStatus, listPasskeys } from '../mfa';

export const mfaKeys = {
	all: ['mfa'] as const,
	status: () => [...mfaKeys.all, 'status'] as const,
	passkeys: () => [...mfaKeys.all, 'passkeys'] as const,
};

/**
 * `GET /auth/mfa/status`. The security settings screen gates it on
 * `/auth/methods` reporting MFA (via a derived options store), so a
 * deployment without the module never probes it; the pending-MFA screens
 * always fetch it to pick the factors.
 */
export const mfaStatusQueryOptions = () =>
	queryOptions({
		queryKey: mfaKeys.status(),
		queryFn: getMfaStatus,
		staleTime: 30_000,
		retry: 0,
	});

/** `GET /auth/webauthn/passkeys` for the account. */
export const passkeysQueryOptions = () =>
	queryOptions({
		queryKey: mfaKeys.passkeys(),
		queryFn: listPasskeys,
		staleTime: 60_000,
		retry: 0,
	});
