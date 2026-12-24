import { render } from 'svelte/server';
import { describe, expect, it } from 'vitest';
import type { NetworkDecision } from '$lib/api/firewall';
import type { NetworkSessionDetail } from '$lib/api/firewall-sessions';
import SessionLogView from './network-session-log-view.svelte';

function decision(sequence: number, overrides: Partial<NetworkDecision> = {}): NetworkDecision {
	return {
		sequence_number: sequence,
		id: `row-${sequence}`,
		session_id: 'session-1',
		agent_id: 'agent-1',
		workspace_id: 'workspace-1',
		organization_id: 'org-1',
		owner_id: 'owner-1',
		client_sequence_number: sequence,
		action: sequence === 2 ? 'deny' : 'allow',
		protocol: 'tcp',
		direction: 'outbound',
		destination: `host-${sequence}.example:443`,
		port: 443,
		matched_rule: sequence === 2 ? null : 'rule-1',
		policy_version: 3,
		captured_at: '2026-12-20T00:00:00Z',
		...overrides,
	};
}

function session(overrides: Partial<NetworkSessionDetail> = {}): NetworkSessionDetail {
	return {
		id: 'session-1',
		agent_id: 'agent-1',
		workspace_id: 'workspace-1',
		organization_id: 'org-1',
		owner_id: 'owner-1',
		confined_process_name: 'sandbox',
		last_sequence_number: 2,
		started_at: '2026-12-20T00:00:00Z',
		updated_at: null,
		agent_name: 'agent-one',
		workspace_name: 'ws-ada',
		workspace_owner: 'ada',
		can_read_workspace: true,
		...overrides,
	};
}

describe('NetworkSessionLogView', () => {
	it('renders rows in ascending sequence order with redaction and authorized links', () => {
		const { body } = render(SessionLogView, {
			props: {
				sessionId: 'session-1',
				session: session(),
				rows: [
					decision(2),
					decision(1, {
						destination: 'https://svc:sup3r-s3cret@registry.example.com/pkg',
					}),
				],
			},
		});
		expect(body.indexOf('data-session-log-row="1"')).toBeLessThan(
			body.indexOf('data-session-log-row="2"')
		);
		expect(body).toContain('registry.example.com');
		expect(body).not.toContain('sup3r-s3cret');
		expect(body).toContain('Workspace: ws-ada');
		expect(body).toContain('Agent: agent-one');
		expect(body).toContain('href="/@ada/ws-ada"');
		expect(body).toContain('href="/@ada/ws-ada.agent-one"');
	});

	it('does not render workspace or agent links without workspace read', () => {
		const { body } = render(SessionLogView, {
			props: {
				sessionId: 'session-1',
				session: session({
					can_read_workspace: false,
					agent_name: null,
					workspace_name: null,
					workspace_owner: null,
				}),
				rows: [],
			},
		});
		expect(body).toContain('data-session-links-hidden');
		expect(body).toContain('require workspace/read');
		expect(body).not.toContain('href="/@');
	});

	it('renders loading, detail-error, log-error, and empty states honestly', () => {
		const pending = render(SessionLogView, {
			props: { sessionId: 'session-1', session: null, rows: [], pending: true },
		});
		expect(pending.body).toContain('Loading session details');
		expect(pending.body).toContain('Loading session logs');

		const missing = Object.assign(new Error('not found'), { status: 404 });
		const detailFailure = render(SessionLogView, {
			props: { sessionId: 'missing', session: null, rows: [], detailError: missing },
		});
		expect(detailFailure.body).toContain('does not exist or is not visible');

		const failed = render(SessionLogView, {
			props: {
				sessionId: 'session-1',
				session: session(),
				rows: [],
				error: new Error('offline'),
				onretry: () => undefined,
			},
		});
		expect(failed.body).toContain('Session logs unavailable');
		expect(failed.body).toContain('offline');
		expect(failed.body).toContain('Try again');

		const empty = render(SessionLogView, {
			props: { sessionId: 'session-1', session: session(), rows: [] },
		});
		expect(empty.body).toContain('No decisions in this session');
	});

	it('keeps loaded rows visible during a refresh failure and offers later pages', () => {
		const { body } = render(SessionLogView, {
			props: {
				sessionId: 'session-1',
				session: session(),
				rows: [decision(1)],
				error: new Error('blip'),
				hasMore: true,
				onloadmore: () => undefined,
			},
		});
		expect(body).toContain('host-1.example');
		expect(body).toContain('Refresh failed');
		expect(body).toContain('Load more logs');
	});
});
