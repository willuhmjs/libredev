import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function source(path: string): string {
	return readFileSync(new URL(path, import.meta.url), 'utf8');
}

const page = source('./+page.svelte');
const queries = source('../../../../../../lib/api/queries/workspaces.ts');

describe('build detail route', () => {
	it('renders projected resources, agents, and available startup-log controls', () => {
		expect(page).toContain('{#each resources as resource (resource.id)}');
		expect(page).toContain('{resource.name}');
		expect(page).toContain('{#each resource.agents ?? [] as agent (agent.id)}');
		expect(page).toContain('Agent: {agent.name}');
		expect(page).toContain('<AgentStartupLogs agentId={agent.id} agentName={agent.name} />');
	});

	it('uses the detail fetched after build-number resolution, not the list row', () => {
		expect(page).toContain('workspaceBuildByNumQueryOptions(workspace.data?.id, buildNum)');
		expect(page).toContain('const resources = $derived(build.data?.resources ?? null);');
		expect(queries).toContain('const summary = await findWorkspaceBuild(workspaceId, buildNum);');
		expect(queries).toContain('return getBuild(summary.id);');
	});

	it('drops the stale resource endpoint fallback', () => {
		expect(page).not.toMatch(
			/does not embed resources yet|resource fan-out endpoint\s+arrives|not served yet/i
		);
		expect(page).toContain('No resources have been projected for this build yet.');
	});
});
