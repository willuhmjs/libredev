import { writable } from 'svelte/store';

export type TerminalConnectionState =
	'connecting' | 'connected' | 'reconnecting' | 'disconnected' | 'exited';

/** Connection details displayed by one terminal component. */
export interface TerminalStatusSnapshot {
	state: TerminalConnectionState;
	latencyMs: number | null;
	exitCode: number | null;
}

/** Create isolated connection and latency state for one terminal component. */
export function createTerminalStatusStore() {
	const store = writable<TerminalStatusSnapshot>({
		state: 'connecting',
		latencyMs: null,
		exitCode: null,
	});
	return {
		subscribe: store.subscribe,
		setState(state: TerminalConnectionState, latencyMs: number | null = null): void {
			store.update((current) => ({
				state,
				latencyMs,
				exitCode: state === 'exited' ? current.exitCode : null,
			}));
		},
		exited(code: number | null): void {
			store.set({ state: 'exited', latencyMs: null, exitCode: code });
		},
	};
}

/** Human-readable connection state for the terminal badge. */
export function terminalStateLabel(state: TerminalConnectionState): string {
	switch (state) {
		case 'connecting':
			return 'Connecting';
		case 'connected':
			return 'Connected';
		case 'reconnecting':
			return 'Reconnecting';
		case 'disconnected':
			return 'Disconnected';
		case 'exited':
			return 'Process exited';
	}
}
