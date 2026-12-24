import { render } from 'svelte/server';
import { describe, expect, it } from 'vitest';
import type { BuildTimings } from '$lib/api/build-timings';
import BuildTimelineView from './build-timeline-view.svelte';

const at = (seconds: number) => new Date(Date.UTC(2026, 0, 1, 0, 0, seconds)).toISOString();

const timings: BuildTimings = {
	provisioner_timings: [
		{
			job_id: 'job-1',
			started_at: at(0),
			ended_at: at(5),
			stage: 'apply',
			source: 'terraform',
			action: 'create',
			resource: 'libredev_instance.main',
		},
	],
	agent_script_timings: [
		{
			started_at: at(1),
			ended_at: at(3),
			exit_code: 7,
			stage: 'start',
			status: 'exit_failure',
			display_name: 'Install dependencies',
			workspace_agent_id: 'agent-1',
			workspace_agent_name: 'main',
		},
	],
	agent_connection_timings: [
		{
			started_at: at(0),
			ended_at: at(1),
			stage: 'connect',
			workspace_agent_id: 'agent-1',
			workspace_agent_name: 'main',
		},
	],
};

describe('BuildTimelineView', () => {
	it('renders the timeline and failed script diagnostics', () => {
		const { body } = render(BuildTimelineView, { props: { timings } });
		expect(body).toContain('Build timeline');
		expect(body).toContain('libredev_instance.main');
		expect(body).toContain('Install dependencies');
		expect(body).toContain('exit_failure');
		expect(body).toContain('exit 7');
		expect(body).toContain('main connection');
		expect(body).toContain('data-kind="script"');
	});

	it('renders an honest empty state for failed builds without agent rows', () => {
		const { body } = render(BuildTimelineView, {
			props: {
				timings: {
					provisioner_timings: [],
					agent_script_timings: [],
					agent_connection_timings: [],
				},
			},
		});
		expect(body).toContain('No timing data is available');
	});
});
