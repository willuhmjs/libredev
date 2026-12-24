import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const source = readFileSync(new URL('./resource-agent.svelte', import.meta.url), 'utf8');

describe('ResourceAgent usage UI contract', () => {
	it('reads usage through the authorized agent-detail projection', () => {
		expect(source).toContain("from '$lib/api/agent-resource-stats'");
		expect(source).toContain('fetchAgentResourceStats(agentId)');
		// The id string, not the agent object, keys the read.
		expect(source).toContain('const agentId = $derived(agent.id)');
	});

	it('keeps loading, permission, error, no-capability, no-data, and current branches distinct', () => {
		for (const branch of [
			"usageState === 'loading'",
			"usageState === 'forbidden'",
			"usageState === 'error'",
			"usageState === 'no-capability'",
			"usageState === 'no-data'",
			"usageState === 'current'",
		]) {
			expect(source).toContain(branch);
		}
		expect(source).toContain('data-usage-state={usageState}');
	});

	it('never renders missing data as zero usage', () => {
		expect(source).toContain('that is no data, not zero');
		// No-data text appears in BOTH absence branches (old server, no
		// samples); a zero may only come from a real sample.
		expect(source.match(/not zero\s+usage/g)?.length).toBeGreaterThanOrEqual(2);
		expect(source).toContain('{formatCpu(current.cpu_percent)}');
		expect(source).toContain('{formatMemory(current.memory_bytes)}');
	});

	it('exposes current values accessibly', () => {
		expect(source).toContain('data-cpu-meter');
		expect(source).toContain('aria-label="CPU usage for agent {agent.name}"');
		expect(source).toContain('aria-valuetext=');
		expect(source).toContain('data-usage-cpu={current.cpu_percent}');
		expect(source).toContain('data-usage-memory={current.memory_bytes}');
		expect(source).toContain('<dt class="text-content-muted">CPU now</dt>');
		expect(source).toContain('<dt class="text-content-muted">Memory in use now</dt>');
	});

	it('renders the bounded recent history with the declared retention horizon', () => {
		expect(source).toContain('Recent history');
		expect(source).toContain('data-history-sample');
		expect(source).toContain('aria-label="Recent resource usage history for agent {agent.name}"');
		// The horizon comes from the server-declared value, never assumed.
		expect(source).toContain('retention_secs');
		expect(source).toContain('server-retained for');
	});

	it('uses live-status roles for pending loads and failures, with a retry', () => {
		expect(source).toContain('role="status">Loading resource usage');
		expect(source).toContain('role="alert"');
		expect(source).toContain('>Retry</button>');
	});

	it('states the permission denial instead of a generic failure', () => {
		expect(source).toContain('Workspace read permission is required');
	});
});
