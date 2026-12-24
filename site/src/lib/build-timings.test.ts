import { describe, expect, it } from 'vitest';
import type { BuildTimings } from './api/build-timings';
import {
	buildTimelineEntries,
	formatDuration,
	timelineBounds,
	timelinePosition,
} from './build-timings';

const at = (seconds: number) => new Date(Date.UTC(2026, 0, 1, 0, 0, seconds)).toISOString();

function timings(): BuildTimings {
	return {
		provisioner_timings: [
			{
				job_id: 'job-1',
				started_at: at(0),
				ended_at: at(10),
				stage: 'apply',
				source: 'terraform',
				action: 'create',
				resource: 'libredev_instance.main',
			},
			{
				job_id: 'job-1',
				started_at: 'not-a-date',
				ended_at: at(12),
				stage: 'invalid',
				source: '',
				action: '',
				resource: '',
			},
		],
		agent_script_timings: [
			{
				started_at: at(2),
				ended_at: at(4),
				exit_code: 1,
				stage: 'start',
				status: 'exit_failure',
				display_name: 'Install',
				workspace_agent_id: 'agent-1',
				workspace_agent_name: 'main',
			},
			{
				started_at: at(5),
				ended_at: at(7),
				exit_code: 0,
				stage: 'start',
				status: 'ok',
				display_name: 'Install',
				workspace_agent_id: 'agent-1',
				workspace_agent_name: 'main',
			},
			{
				started_at: 'invalid',
				ended_at: at(30),
				exit_code: 9,
				stage: 'start',
				status: 'exit_failure',
				display_name: 'Install',
				workspace_agent_id: 'agent-1',
				workspace_agent_name: 'main',
			},
			{
				started_at: at(20),
				ended_at: at(22),
				exit_code: 0,
				stage: 'stop',
				status: 'ok',
				display_name: 'Install',
				workspace_agent_id: 'agent-1',
				workspace_agent_name: 'main',
			},
		],
		agent_connection_timings: [
			{
				started_at: at(0),
				ended_at: at(2),
				stage: 'connect',
				workspace_agent_id: 'agent-1',
				workspace_agent_name: 'main',
			},
		],
	};
}

describe('build timeline model', () => {
	it('combines stages, latest start scripts, and connections chronologically', () => {
		const entries = buildTimelineEntries(timings());
		expect(entries.map((entry) => entry.kind)).toEqual(['connection', 'provisioner', 'script']);
		expect(entries[2].label).toBe('Install');
		expect(entries[2].startedAt.toISOString()).toBe(at(5));
		expect(entries[2].status).toBe('ok');
		expect(entries.some((entry) => entry.stage === 'stop')).toBe(false);
		expect(entries.some((entry) => entry.stage === 'invalid')).toBe(false);
	});

	it('computes bounds and clamps bars to the shared timeline', () => {
		const entries = buildTimelineEntries(timings());
		const bounds = timelineBounds(entries);
		expect(bounds?.start.toISOString()).toBe(at(0));
		expect(bounds?.end.toISOString()).toBe(at(10));
		expect(timelinePosition(entries[1], bounds!)).toEqual({ left: 0, width: 100 });
		expect(timelinePosition(entries[2], bounds!)).toEqual({ left: 50, width: 20 });
	});

	it('formats durations without hiding sub-second timings', () => {
		expect(formatDuration(0)).toBe('0 ms');
		expect(formatDuration(42)).toBe('42 ms');
		expect(formatDuration(1_500)).toBe('1.5 s');
		expect(formatDuration(65_000)).toBe('1 min 5 s');
	});
});
