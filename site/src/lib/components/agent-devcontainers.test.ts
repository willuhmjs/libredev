import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const source = readFileSync(new URL('./agent-devcontainers.svelte', import.meta.url), 'utf8');

describe('AgentDevcontainers child connection contract', () => {
	it('receives the workspace id the port-share routes are keyed by', () => {
		expect(source).toContain('workspaceId: string;');
		expect(source).toContain('upsertPortShareMutationOptions(workspaceId, queryClient)');
	});

	it('names the child in the exact CLI commands it can be reached with', () => {
		// A child is an ordinary agent: SSH rides the owner/workspace.agent
		// form and forwarding names it with --agent. The CLI and the server
		// still decide authorization on use; these only hand the command over.
		expect(source).toContain('`libredev ssh ${owner}/${workspace}.${container.name}`');
		expect(source).toContain('--agent ${container.name} --tcp LOCAL:');
		expect(source).toContain('writeClipboard');
	});

	it('gates the terminal on readiness but only the child row on presence', () => {
		// Terminal keeps the strict running+ready gate; SSH/forward need
		// only the child agent row, because the CLI autostarts on demand.
		expect(source).toContain('disabled={!terminalReady(container)}');
		expect(source).toContain('disabled={!child}');
		expect(source).toContain('agents.find((candidate) => candidate.id === container.agent_id)');
	});

	it('states honestly when the child agent is not in the latest build', () => {
		expect(source).toContain('No agent in latest build');
		expect(source).toContain('cannot be reached');
	});

	it('shares a child port through the same capped route with an honest refusal', () => {
		// The share POST is the workspace port-share route verbatim: the
		// server's permission/cap denial renders, the client never relaxes
		// the range or the level vocabulary.
		expect(source).toContain('upsertShare.mutateAsync');
		expect(source).toContain('agent_name: container.name');
		expect(source).toContain('port >= 9 && port <= 65_535');
		expect(source).toContain('DELEGABLE_PORT_SHARE_LEVELS');
		expect(source).toContain('Port share refused');
		expect(source).toContain('role="alert"');
	});

	it('retains loading and honest empty states for the child list', () => {
		expect(source).toContain('Loading dev containers for agent');
		expect(source).toContain('role="status"');
		expect(source).toContain('No dev containers under agent');
	});
});
