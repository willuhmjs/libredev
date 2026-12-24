import { describe, expect, it } from 'vitest';
import { ApiError } from './api/client';
import type { WorkspaceAgent } from './api/types.gen';
import {
	CONTROL_PLANE_DESCRIPTION,
	CONTROL_PLANE_TITLE,
	errorPresentation,
	formatDurationMs,
	healthChipClass,
	isActiveBuildConflict,
	isAgentHealthy,
	isControlPlaneUnavailable,
	isJobActive,
	isJobTerminal,
	isTerminalTargetReady,
	isWorkspaceStatusActive,
	statusChipClass,
	workspaceHealthView,
} from './status';

function apiError(status: number, body: { message: string; code?: string; detail?: string }) {
	return new ApiError(status, body);
}

describe('statusChipClass', () => {
	it('maps wire statuses onto ld-status tone classes', () => {
		expect(statusChipClass('running')).toBe('ld-status--running');
		expect(statusChipClass('pending')).toBe('ld-status--starting');
		expect(statusChipClass('stopping')).toBe('ld-status--deleting');
		expect(statusChipClass('deleted')).toBe('ld-status--stopped');
		expect(statusChipClass('canceled')).toBe('ld-status--failed');
	});

	it('folds unknown strings into the neutral tone', () => {
		expect(statusChipClass('teleporting')).toBe('text-content-muted');
		expect(statusChipClass('unknown')).toBe('text-content-muted');
	});
});

describe('active and terminal sets (spec 05)', () => {
	it('treats in-flight workspace statuses as active', () => {
		for (const status of ['pending', 'starting', 'stopping', 'canceling', 'deleting']) {
			expect(isWorkspaceStatusActive(status)).toBe(true);
		}
		for (const status of ['running', 'stopped', 'deleted', 'failed', 'canceled', 'unknown']) {
			expect(isWorkspaceStatusActive(status)).toBe(false);
		}
	});

	it('job active and terminal sets match the Active()/terminal table', () => {
		expect(['pending', 'running', 'canceling'].map(isJobActive)).toEqual([true, true, true]);
		expect(['succeeded', 'failed', 'canceled'].map(isJobActive)).toEqual([false, false, false]);
		expect(['succeeded', 'failed', 'canceled'].map(isJobTerminal)).toEqual([true, true, true]);
		expect(isJobTerminal('running')).toBe(false);
	});
});

describe('terminal target readiness', () => {
	const readyAgent = { lifecycle_state: 'ready', status: 'connected' } as const;

	it('requires a running workspace and a ready, connected agent', () => {
		expect(isTerminalTargetReady('running', readyAgent)).toBe(true);
		expect(isTerminalTargetReady('running', undefined)).toBe(false);
		expect(
			isTerminalTargetReady('running', { lifecycle_state: 'ready', status: 'disconnected' })
		).toBe(false);
		expect(
			isTerminalTargetReady('running', { lifecycle_state: 'starting', status: 'connected' })
		).toBe(false);
	});

	it('disables every non-running workspace state, including failures and deletion', () => {
		for (const status of [
			'pending',
			'starting',
			'stopping',
			'stopped',
			'deleting',
			'deleted',
			'failed',
			'canceling',
			'canceled',
			'unknown',
		]) {
			expect(isTerminalTargetReady(status, readyAgent)).toBe(false);
		}
	});
});

describe('errorPresentation', () => {
	it('reads 503 and unreachable servers as control plane unavailable', () => {
		const down = errorPresentation(
			apiError(503, { message: 'unavailable', detail: 'no database', code: 'UNAVAILABLE' })
		);
		expect(down.kind).toBe('unavailable');
		expect(down.title).toBe(CONTROL_PLANE_TITLE);
		// The server detail rides along when present.
		expect(down.description).toBe('no database');

		expect(errorPresentation(apiError(0, { message: 'unreachable' })).kind).toBe('unavailable');
	});

	it('reads 404 on a list endpoint as an unmounted router, elsewhere as missing', () => {
		const notFound = apiError(404, { message: 'Resource not found', code: 'NOT_FOUND' });
		expect(errorPresentation(notFound, true)).toEqual({
			kind: 'unavailable',
			title: CONTROL_PLANE_TITLE,
			description: CONTROL_PLANE_DESCRIPTION,
		});
		expect(errorPresentation(notFound, false).kind).toBe('notFound');
	});

	it('surfaces the server message for other failures and plain errors', () => {
		const boom = errorPresentation(apiError(400, { message: 'bad name' }));
		expect(boom).toEqual({ kind: 'error', title: 'Request failed', description: 'bad name' });

		const plain = errorPresentation(new Error('socket hang up'));
		expect(plain.kind).toBe('error');
		expect(plain.description).toBe('socket hang up');
	});

	it('isControlPlaneUnavailable agrees with the presentation kind', () => {
		expect(isControlPlaneUnavailable(apiError(503, { message: 'x' }))).toBe(true);
		expect(isControlPlaneUnavailable(apiError(404, { message: 'x' }), true)).toBe(true);
		expect(isControlPlaneUnavailable(apiError(404, { message: 'x' }), false)).toBe(false);
	});
});

describe('isActiveBuildConflict', () => {
	it('flags only the spec 05 active-build guard status', () => {
		expect(isActiveBuildConflict(apiError(409, { message: 'already active' }))).toBe(true);
		expect(isActiveBuildConflict(apiError(400, { message: 'bad request' }))).toBe(false);
		expect(isActiveBuildConflict(new Error('boom'))).toBe(false);
	});
});

describe('formatDurationMs', () => {
	it('formats millisecond spans for read-only TTL display', () => {
		expect(formatDurationMs(86_400_000)).toBe('1 day');
		expect(formatDurationMs(3_600_000 * 26)).toBe('1 day 2 hours');
		expect(formatDurationMs(90_000)).toBe('1 minute');
		expect(formatDurationMs(45_000)).toBe('45 seconds');
	});

	it('returns null for absent or nonsensical values', () => {
		expect(formatDurationMs(null)).toBeNull();
		expect(formatDurationMs(undefined)).toBeNull();
		expect(formatDurationMs(-1)).toBeNull();
		expect(formatDurationMs(Number.NaN)).toBeNull();
	});
});

describe('workspaceHealthView', () => {
	function agent(overrides: Partial<WorkspaceAgent> & { id: string }): WorkspaceAgent {
		return {
			name: overrides.id,
			status: 'connected',
			lifecycle_state: 'ready',
			...overrides,
		} as WorkspaceAgent;
	}
	function build(agents: WorkspaceAgent[]) {
		return {
			resources: [{ id: 'r1', agents }],
		} as unknown as Parameters<typeof workspaceHealthView>[1];
	}

	it('is honest about a missing projection: running without data is unknown, never healthy', () => {
		expect(workspaceHealthView('running', undefined).state).toBe('unknown');
		expect(workspaceHealthView('running', null).state).toBe('unknown');
		expect(workspaceHealthView('running', {}).state).toBe('unknown');
		expect(workspaceHealthView('running', { resources: [] }).state).toBe('unknown');
		expect(workspaceHealthView('running', build([])).state).toBe('unknown');
	});

	it('is healthy only when every projected agent is healthy', () => {
		const view = workspaceHealthView(
			'running',
			build([agent({ id: 'a' }), agent({ id: 'b', lifecycle_state: 'ready' })])
		);
		expect(view.state).toBe('healthy');
		expect(view.failingAgentIds).toEqual([]);
	});

	it('trusts the served health rollup over the raw fields', () => {
		const served = agent({ id: 'a', health: { healthy: false, reason: 'disk full' } });
		const view = workspaceHealthView('running', build([served]));
		expect(view.state).not.toBe('healthy');
	});

	it('reads an agent stuck starting as still transitioning, not unhealthy', () => {
		const view = workspaceHealthView(
			'running',
			build([agent({ id: 'a', lifecycle_state: 'starting', status: 'connecting' })])
		);
		expect(view.state).toBe('transitioning');
	});

	it('names failed agents when the build is running but an agent died', () => {
		const view = workspaceHealthView(
			'running',
			build([agent({ id: 'good' }), agent({ id: 'bad', lifecycle_state: 'start_error' })])
		);
		expect(view.state).toBe('unhealthy');
		expect(view.failingAgentIds).toEqual(['bad']);
	});

	it('maps terminal and quiet workspace statuses onto honest labels', () => {
		expect(workspaceHealthView('failed', build([agent({ id: 'a' })])).state).toBe('unhealthy');
		expect(workspaceHealthView('canceled', undefined).state).toBe('unhealthy');
		expect(workspaceHealthView('stopped', undefined).state).toBe('stopped');
		expect(workspaceHealthView('deleted', undefined).state).toBe('stopped');
		expect(workspaceHealthView('starting', undefined).state).toBe('transitioning');
		expect(workspaceHealthView('canceling', undefined).state).toBe('transitioning');
		expect(workspaceHealthView(undefined, undefined).state).toBe('unknown');
	});

	it('mirrors the per-agent rollup and tones', () => {
		expect(isAgentHealthy(agent({ id: 'a' }))).toBe(true);
		expect(isAgentHealthy(agent({ id: 'a', status: 'disconnected' }))).toBe(false);
		expect(isAgentHealthy(null)).toBe(false);
		expect(healthChipClass('healthy')).toBe('ld-status--running');
		expect(healthChipClass('unhealthy')).toBe('ld-status--failed');
		expect(healthChipClass('unknown')).toBe('text-content-muted');
	});
});
