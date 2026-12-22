import { derived, writable } from 'svelte/store';

/**
 * Connection status store (spec 12 shell contract: a small store, not a
 * query). Fed by query/stream successes and failures plus the periodic
 * /health probe in the shell.
 */

export type ConnectionState = 'online' | 'offline' | 'unknown';

export const connectionState = writable<ConnectionState>('unknown');
export const latencyMs = writable<number | null>(null);

export function reportRequestSuccess(latency?: number): void {
	connectionState.set('online');
	if (latency !== undefined) latencyMs.set(latency);
}

export function reportRequestFailure(): void {
	connectionState.set('offline');
}

export const connectionLabel = derived(connectionState, ($state) => {
	switch ($state) {
		case 'online':
			return 'Connected';
		case 'offline':
			return 'Offline';
		default:
			return 'Checking';
	}
});
