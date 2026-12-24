import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const source = readFileSync(new URL('./agent-ports.svelte', import.meta.url), 'utf8');

describe('AgentListeningPorts UI contract', () => {
	it('subscribes to the authorized watch and releases it with the panel', () => {
		expect(source).toContain('followListeningPorts(agentId, queryClient)');
		expect(source).toContain('subscribeListeningPortsStatus(agentId');
		expect(source).toContain('releaseListeningPorts(agentId)');
		expect(source).toContain('data-ports-stream={streamStatus}');
	});

	it('retains loading, permission, error, no-data, stale, and observed-empty branches', () => {
		for (const branch of [
			"viewState === 'loading'",
			"viewState === 'forbidden'",
			"viewState === 'error'",
			"viewState === 'no-data'",
			'{#if stale}',
			'{#if ports.length === 0}',
		]) {
			expect(source).toContain(branch);
		}
		expect(source).toContain('No TCP listeners reported.');
		expect(source).toContain('Stale report:');
	});

	it('does not present unsupported/no-report as an observed empty listener set', () => {
		expect(source).toContain('scanner may be unsupported');
		expect(source).toContain('no data, not a claim that nothing is listening');
	});

	it('labels a dev container child without changing the report itself', () => {
		// The note is provenance only: a child's card still reads that
		// child's own authorized report, identical in states to a root's.
		expect(source).toContain('note?: string;');
		expect(source).toContain("note = ''");
		expect(source).toContain('{#if note}');
		expect(source).toContain('data-agent-note="dev-container"');
	});
});
