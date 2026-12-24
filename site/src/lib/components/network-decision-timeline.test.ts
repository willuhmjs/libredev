import { render } from 'svelte/server';
import { describe, expect, it } from 'vitest';
import type { NetworkDecision } from '$lib/api/firewall';
import Timeline from './network-decision-timeline.svelte';

function decision(overrides: Partial<NetworkDecision> = {}): NetworkDecision {
	return {
		sequence_number: 1,
		id: `row-${Math.random().toString(36).slice(2)}`,
		session_id: 'session-1',
		agent_id: '0f9d5f4a-1111-7c22-9000-0000000000aa',
		workspace_id: 'workspace-1',
		organization_id: 'org-1',
		owner_id: 'owner-1',
		client_sequence_number: 1,
		action: 'allow',
		protocol: 'tcp',
		direction: 'outbound',
		destination: 'api.example.com',
		port: 443,
		matched_rule: 'rule-1',
		policy_version: 3,
		captured_at: '2026-12-20T00:00:00Z',
		...overrides,
	};
}

describe('NetworkDecisionTimeline', () => {
	it('renders real decisions with badges, rule attribution, and counts', () => {
		const { body } = render(Timeline, {
			props: {
				rows: [
					decision({ action: 'allow', destination: 'dl.example.io' }),
					decision({
						action: 'deny',
						destination: '93.184.216.34',
						port: 25,
						matched_rule: null,
					}),
				],
			},
		});
		expect(body).toContain('2 decisions loaded');
		expect(body).toContain('1 allowed');
		expect(body).toContain('1 denied');
		expect(body).toContain('data-action="allow"');
		expect(body).toContain('data-action="deny"');
		expect(body).toContain('dl.example.io');
		expect(body).toContain('rule-1');
		// A deny without attribution reads as the default action, honestly.
		expect(body).toContain('default deny');
		expect(body).toContain('v3');
		expect(body).toContain('outbound · tcp');
	});

	it('never renders URL credentials even if a stored row carried them', () => {
		const { body } = render(Timeline, {
			props: {
				rows: [decision({ destination: 'https://svc:sup3r-s3cret@registry.example.com' })],
			},
		});
		expect(body).toContain('registry.example.com');
		expect(body).not.toContain('sup3r-s3cret');
		expect(body).not.toContain('svc:');
	});

	it('shows the load-newer affordance only when more rows may exist', () => {
		const rows = [decision()];
		const withMore = render(Timeline, {
			props: { rows, hasMore: true, onloadmore: () => undefined },
		});
		expect(withMore.body).toContain('data-firewall-load-more');
		expect(withMore.body).toContain('Load newer');
		const drained = render(Timeline, {
			props: { rows, hasMore: false, onloadmore: () => undefined },
		});
		expect(drained.body).not.toContain('data-firewall-load-more');
		const capped = render(Timeline, {
			props: {
				rows: Array.from({ length: 3 }, () => decision()),
				hasMore: true,
				truncated: true,
				onloadmore: () => undefined,
			},
		});
		expect(capped.body).not.toContain('data-firewall-load-more');
		expect(capped.body).toContain('data-firewall-truncated');
	});

	it('renders honest empty, filtered-empty, loading, and error states', () => {
		expect(render(Timeline, { props: { rows: [] } }).body).toContain('No network decisions yet');
		expect(render(Timeline, { props: { rows: [], filter: 'deny' } }).body).toContain(
			'No matching network decisions'
		);
		expect(render(Timeline, { props: { rows: [], pending: true } }).body).toContain(
			'Loading network decisions…'
		);
		const failed = render(Timeline, {
			props: { rows: [], error: new Error('offline'), onretry: () => undefined },
		});
		expect(failed.body).toContain('Network decision trail unavailable');
		expect(failed.body).toContain('offline');
		expect(failed.body).toContain('Try again');
	});

	it('translates a permission denial into the membership/auditor explanation', () => {
		const forbidden = Object.assign(new Error('forbidden'), { status: 403 });
		const { body } = render(Timeline, { props: { rows: [], error: forbidden } });
		expect(body).toContain('not a member');
		expect(body).toContain('audit_log/read');
		expect(body).not.toContain('forbidden');
	});

	it('keeps rendered rows visible when a refresh page fails', () => {
		const { body } = render(Timeline, {
			props: { rows: [decision({ destination: 'still-here.example' })], error: new Error('blip') },
		});
		expect(body).toContain('still-here.example');
		expect(body).toContain('Refresh failed');
		expect(body).toContain('data-firewall-error');
	});

	it('exposes filter chips and the agent-filter clear affordance', () => {
		const { body } = render(Timeline, {
			props: {
				rows: [decision()],
				filter: 'allow',
				agentFilter: '0f9d5f4a-1111-7c22-9000-0000000000aa',
				onfilter: () => undefined,
				onclearagent: () => undefined,
			},
		});
		expect(body).toContain('data-filter="all"');
		expect(body).toContain('data-filter="allow"');
		expect(body).toContain('data-filter="deny"');
		expect(body).toContain('aria-pressed="true"');
		expect(body).toContain('data-clear-agent');
	});

	it('exposes a session drill-down action only when the host handles it', () => {
		const withHandler = render(Timeline, {
			props: { rows: [decision({ session_id: 'session-1' })], onselectsession: () => undefined },
		});
		expect(withHandler.body).toContain('data-session-drilldown="session-1"');
		const withoutHandler = render(Timeline, { props: { rows: [decision()] } });
		expect(withoutHandler.body).not.toContain('data-session-drilldown');
	});
});
