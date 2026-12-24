import { describe, expect, it } from 'vitest';
import type { ListeningPortsReport } from './api/ports';
import { portsStreamLabel, portsViewState } from './ports-view';

function report(overrides: Partial<ListeningPortsReport> = {}): ListeningPortsReport {
	return {
		agent_id: 'agent-1',
		protocol: 'tcp',
		ports: [8080],
		collected_at: '2026-01-01T00:00:00Z',
		stale: false,
		...overrides,
	};
}

describe('Ports view states', () => {
	it('distinguishes loading, forbidden, error, and never-reported no-data', () => {
		expect(
			portsViewState({ data: undefined, pending: true, forbidden: false, failure: null })
		).toBe('loading');
		expect(
			portsViewState({ data: undefined, pending: false, forbidden: true, failure: null })
		).toBe('forbidden');
		expect(
			portsViewState({ data: undefined, pending: false, forbidden: false, failure: 'offline' })
		).toBe('error');
		expect(
			portsViewState({
				data: report({ ports: [], collected_at: null }),
				pending: false,
				forbidden: false,
				failure: null,
			})
		).toBe('no-data');
		expect(
			portsViewState({ data: undefined, pending: false, forbidden: false, failure: null })
		).toBe('no-data');
	});

	it('keeps an observed empty list distinct from no data and retains stale state', () => {
		const empty = report({ ports: [], stale: true });
		expect(portsViewState({ data: empty, pending: false, forbidden: false, failure: null })).toBe(
			'empty'
		);
		expect(empty.stale).toBe(true);
		expect(
			portsViewState({ data: report(), pending: false, forbidden: false, failure: null })
		).toBe('ports');
	});

	it('labels live, reconnecting, and polling transports honestly', () => {
		expect(portsStreamLabel('live')).toBe('Live updates');
		expect(portsStreamLabel('reconnecting')).toContain('polling fallback');
		expect(portsStreamLabel('polling')).toBe('Polling fallback');
		expect(portsStreamLabel('idle')).toBe('Connecting…');
	});
});
