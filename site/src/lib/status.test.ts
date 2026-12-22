import { describe, expect, it } from 'vitest';
import { ApiError } from './api/client';
import {
	CONTROL_PLANE_DESCRIPTION,
	CONTROL_PLANE_TITLE,
	errorPresentation,
	formatDurationMs,
	isActiveBuildConflict,
	isControlPlaneUnavailable,
	isJobActive,
	isJobTerminal,
	isWorkspaceStatusActive,
	statusChipClass,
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
