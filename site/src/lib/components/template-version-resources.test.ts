import { render } from 'svelte/server';
import { describe, expect, it } from 'vitest';
import type { Resource, WorkspaceAgent } from '$lib/api/types.gen';
import TemplateVersionResources from './template-version-resources.svelte';

const agent = {
	id: 'agent-1',
	name: 'main',
	architecture: 'amd64',
	operating_system: 'linux',
	lifecycle_state: 'created',
	status: 'connecting',
	instance_id: 'i-123',
	environment_variables: { TOKEN: '***REDACTED***' },
	display_apps: ['vscode'],
	apps: [
		{
			id: 'app-1',
			slug: 'code',
			display_name: 'Code Server',
			url: 'http://127.0.0.1:8080',
			command: null,
			health: 'initializing',
			sharing_level: 'authenticated',
			tooltip: 'Open editor',
		},
	],
	scripts: [
		{
			id: 'script-1',
			display_name: 'Build',
			run_on_start: true,
			run_on_stop: false,
		},
	],
} as unknown as WorkspaceAgent;

const resources = [
	{
		id: 'resource-1',
		job_id: 'job-1',
		transition: 'start',
		kind: 'libredev_instance',
		name: 'main',
		hidden: false,
		icon: '',
		agents: [agent],
		metadata: [{ key: 'password', value: '[redacted]', sensitive: true }],
		daily_cost_credits: 5,
		daily_cost_ms: null,
		created_at: '2026-01-01T00:00:00Z',
	},
] as unknown as Resource[];

describe('TemplateVersionResources', () => {
	it('renders declared resources through the resource and agent display components', () => {
		const { body } = render(TemplateVersionResources, { props: { resources } });
		expect(body).toContain('Resources, agents, and apps declared');
		expect(body).toContain('data-resource-id="resource-1"');
		expect(body).toContain('libredev_instance');
		expect(body).toContain('Agent: main');
		expect(body).toContain('Code Server');
		expect(body).toContain('http://127.0.0.1:8080');
		expect(body).toContain('Build');
		expect(body).toContain('[redacted]');
		expect(body).toContain('***REDACTED***');
	});

	it('has honest loading, error, and empty states', () => {
		const loading = render(TemplateVersionResources, { props: { pending: true } });
		expect(loading.body).toContain('Loading declared resources');

		const failed = render(TemplateVersionResources, {
			props: { error: new Error('Import is still pending') },
		});
		expect(failed.body).toContain('Resources unavailable');
		expect(failed.body).toContain('Import is still pending');

		const empty = render(TemplateVersionResources, { props: { resources: [] } });
		expect(empty.body).toContain('No declared resources');
		expect(empty.body).toContain('completed import did not declare any resources');
	});
});
