/**
 * RFC 8628 device-authorization linking for external Git providers.
 *
 * The signed-in user begins a device flow on a configured provider, types the
 * returned one-time code at the provider's verification URI, and the page
 * polls the exchange route at the provider-provided interval. Pending polls
 * answer as `400` envelopes whose `detail` carries the exact RFC 8628 error
 * token, so branching here stays on the server's stable contract.
 */
import { API_BASE, ApiError, api } from './client';

/** Begin response; durations are seconds, per RFC 8628 section 3.2. */
export interface ExternalAuthDevice {
	device_code: string;
	user_code: string;
	verification_uri: string;
	verification_uri_complete: string;
	expires_in: number;
	interval: number;
}

/** Successful exchange: the server-sanitized local return path. */
export interface ExternalAuthDeviceExchange {
	redirect: string;
}

/** The RFC 8628 section 3.5 error tokens surfaced in envelope `detail`. */
export const DeviceExchangeError = {
	AuthorizationPending: 'authorization_pending',
	SlowDown: 'slow_down',
	ExpiredToken: 'expired_token',
	AccessDenied: 'access_denied',
	InvalidGrant: 'invalid_grant',
} as const;

/** What the UI should do after a failed poll. */
export type DevicePollOutcome = 'pending' | 'slow_down' | 'expired' | 'denied' | 'fatal';

/** RFC 8628 section 3.5: `slow_down` means raise the interval by 5 seconds. */
export const SLOW_DOWN_STEP_SECS = 5;

const devicePath = (providerId: string): string =>
	`/external-auth/${encodeURIComponent(providerId)}/device`;

/** Ask the server to start a device authorization for this provider. */
export function beginDeviceLink(
	providerId: string,
	redirect?: string,
	fetch?: typeof globalThis.fetch
): Promise<ExternalAuthDevice> {
	const query = redirect ? `?redirect=${encodeURIComponent(redirect)}` : '';
	return api<ExternalAuthDevice>(`${devicePath(providerId)}${query}`, { fetch });
}

/** One poll of the exchange endpoint. Throws {@link ApiError} until linked. */
export function exchangeDeviceCode(
	providerId: string,
	deviceCode: string,
	fetch?: typeof globalThis.fetch
): Promise<ExternalAuthDeviceExchange> {
	return api<ExternalAuthDeviceExchange>(devicePath(providerId), {
		method: 'POST',
		body: { device_code: deviceCode },
		fetch,
	});
}

/**
 * Map a failed exchange onto the polling state machine. Only
 * `authorization_pending` and `slow_down` are retryable; every other failure
 * ends this attempt (the page then offers a fresh begin).
 */
export function pollOutcome(error: unknown): DevicePollOutcome {
	if (error instanceof ApiError) {
		switch (error.detail) {
			case DeviceExchangeError.AuthorizationPending:
				return 'pending';
			case DeviceExchangeError.SlowDown:
				return 'slow_down';
			case DeviceExchangeError.ExpiredToken:
				return 'expired';
			case DeviceExchangeError.AccessDenied:
				return 'denied';
			default:
				return 'fatal';
		}
	}
	// Network blips while waiting on a human are not fatal: keep polling.
	return 'pending';
}

/**
 * Seconds until the next poll. The server persists any `slow_down` bump, but
 * honoring it client-side too keeps the wire quiet immediately.
 */
export function nextIntervalSecs(outcome: DevicePollOutcome, current: number): number {
	return outcome === 'slow_down' ? current + SLOW_DOWN_STEP_SECS : current;
}

/** The server-side device surface is only reachable for configured providers. */
export function deviceLinkHref(providerId: string, redirect?: string): string {
	const query = redirect
		? `?provider=${encodeURIComponent(providerId)}&redirect=${encodeURIComponent(redirect)}`
		: `?provider=${encodeURIComponent(providerId)}`;
	return `/login/device${query}`;
}

/** Raw server URL for tests/copy paths that want the begin endpoint itself. */
export function deviceBeginUrl(providerId: string, redirect?: string): string {
	const query = redirect ? `?redirect=${encodeURIComponent(redirect)}` : '';
	return `${API_BASE}${devicePath(providerId)}${query}`;
}
