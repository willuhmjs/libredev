import { get } from 'svelte/store';
import { describe, expect, it } from 'vitest';
import { createTerminalStatusStore, terminalStateLabel } from './status';

describe('terminal status store', () => {
	it('tracks latency and exit state through connection transitions', () => {
		const status = createTerminalStatusStore();
		expect(get(status)).toEqual({ state: 'connecting', latencyMs: null, exitCode: null });
		status.setState('connected', 42);
		expect(get(status)).toEqual({ state: 'connected', latencyMs: 42, exitCode: null });
		status.exited(7);
		expect(get(status)).toEqual({ state: 'exited', latencyMs: null, exitCode: 7 });
		status.setState('exited', null);
		expect(get(status).exitCode).toBe(7);
		status.setState('reconnecting');
		expect(get(status)).toEqual({ state: 'reconnecting', latencyMs: null, exitCode: null });
	});

	it('keeps component stores isolated', () => {
		const first = createTerminalStatusStore();
		const second = createTerminalStatusStore();
		first.setState('connected', 10);
		expect(get(first)).toEqual({ state: 'connected', latencyMs: 10, exitCode: null });
		expect(get(second)).toEqual({ state: 'connecting', latencyMs: null, exitCode: null });
	});

	it('labels every public state', () => {
		expect(
			(['connecting', 'connected', 'reconnecting', 'disconnected', 'exited'] as const).map(
				terminalStateLabel
			)
		).toEqual(['Connecting', 'Connected', 'Reconnecting', 'Disconnected', 'Process exited']);
	});
});
