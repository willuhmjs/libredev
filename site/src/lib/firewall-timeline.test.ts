import { describe, expect, it } from 'vitest';
import type { DecisionPage, NetworkDecision } from './api/firewall';
import {
	applyFailure,
	applyPage,
	beginLoad,
	canLoadMore,
	initialTimeline,
	MAX_TIMELINE_ROWS,
	parseDecisionFilter,
	policySummary,
	redactDestination,
	resetTimeline,
	ruleLabel,
	summarize,
	trailPermissionNotice,
} from './firewall-timeline';

function decision(overrides: Partial<NetworkDecision> = {}): NetworkDecision {
	return {
		sequence_number: 1,
		id: `row-${Math.random()}`,
		session_id: 'session-1',
		agent_id: 'agent-1',
		workspace_id: 'workspace-1',
		organization_id: 'org-1',
		owner_id: 'owner-1',
		client_sequence_number: 1,
		action: 'allow',
		protocol: 'tcp',
		direction: 'outbound',
		destination: 'api.example.com:443',
		port: 443,
		matched_rule: 'rule-1',
		policy_version: 3,
		captured_at: '2026-12-20T00:00:00Z',
		...overrides,
	};
}

function page(rows: NetworkDecision[], next: number): DecisionPage {
	return { decisions: rows, next_sequence_number: next };
}

describe('timeline cursor reducer', () => {
	it('starts at cursor zero, pending, and willing to load', () => {
		const state = initialTimeline();
		expect(state.cursor).toBe(0);
		expect(state.pending).toBe(true);
		expect(state.rows).toEqual([]);
		expect(canLoadMore(state)).toBe(true);
	});

	it('appends pages in arrival order and advances the cursor', () => {
		let state = initialTimeline();
		state = beginLoad(state);
		expect(state.loading).toBe(true);
		const first = [decision({ sequence_number: 1 }), decision({ sequence_number: 2 })];
		state = applyPage(state, page(first, 2), 2);
		expect(state.rows.map((row) => row.sequence_number)).toEqual([1, 2]);
		expect(state.cursor).toBe(2);
		expect(state.loading).toBe(false);
		expect(state.pending).toBe(false);
		// A full page means more may exist; a short page ends the trail.
		expect(state.hasMore).toBe(true);
		state = applyPage(state, page([decision({ sequence_number: 3 })], 3), 2);
		expect(state.rows).toHaveLength(3);
		expect(state.cursor).toBe(3);
		expect(state.hasMore).toBe(false);
		expect(canLoadMore(state)).toBe(false);
	});

	it('dedupes rows replayed across overlapping pages', () => {
		let state = initialTimeline();
		const row = decision({ sequence_number: 1, id: 'shared' });
		state = applyPage(state, page([row], 1), 1);
		state = applyPage(state, page([row, decision({ sequence_number: 2 })], 2), 2);
		expect(state.rows.map((entry) => entry.id)).toEqual(['shared', expect.any(String)]);
		expect(state.rows).toHaveLength(2);
	});

	it('drops a stale page that rewinds the cursor', () => {
		let state = applyPage(initialTimeline(), page([decision({ sequence_number: 5 })], 5), 1);
		const before = state;
		// A reset races an old fetch: the late page's cursor is behind.
		state = applyPage({ ...state, cursor: 9 }, page([decision({ sequence_number: 6 })], 6), 1);
		expect(state.cursor).toBe(9);
		expect(state.rows).toEqual(before.rows);
		expect(state.loading).toBe(false);
	});

	it('keeps already-rendered rows when a load fails', () => {
		let state = applyPage(initialTimeline(), page([decision()], 1), 1);
		state = applyFailure(state, new Error('boom'));
		expect(state.rows).toHaveLength(1);
		expect(state.error?.message).toBe('boom');
		expect(state.pending).toBe(false);
		// Recovery clears the error.
		state = applyPage(state, page([decision({ sequence_number: 2 })], 2), 1);
		expect(state.error).toBeNull();
		expect(state.rows).toHaveLength(2);
	});

	it('stops at the render cap and reports the truncation', () => {
		let state = initialTimeline();
		const flood = Array.from({ length: 10 }, (_, index) =>
			decision({ sequence_number: index + 1 })
		);
		// Feed the cap in full pages of ten.
		let cursor = 0;
		for (let filled = 0; filled < MAX_TIMELINE_ROWS; filled += 10) {
			cursor += 10;
			state = applyPage(
				state,
				page(
					flood.map((row, i) => ({ ...row, id: `r${filled}-${i}` })),
					cursor
				),
				10
			);
		}
		expect(state.rows).toHaveLength(MAX_TIMELINE_ROWS);
		expect(state.truncated).toBe(true);
		expect(canLoadMore(state)).toBe(false);
	});

	it('reset returns to page one with an empty cursor', () => {
		const state = applyPage(initialTimeline(), page([decision()], 7), 1);
		const fresh = resetTimeline();
		expect(fresh.cursor).toBe(0);
		expect(fresh.rows).toEqual([]);
		expect(fresh.pending).toBe(true);
		expect(state.cursor).toBe(7);
	});
});

describe('timeline display helpers', () => {
	it('parses the decision filter strictly', () => {
		expect(parseDecisionFilter('allow')).toBe('allow');
		expect(parseDecisionFilter('deny')).toBe('deny');
		expect(parseDecisionFilter('maybe')).toBeNull();
		expect(parseDecisionFilter(null)).toBeNull();
		expect(parseDecisionFilter(undefined)).toBeNull();
	});

	it('counts allows and denies over the loaded window', () => {
		const rows = [
			decision({ action: 'allow' }),
			decision({ action: 'deny' }),
			decision({ action: 'allow' }),
		];
		expect(summarize(rows)).toEqual({ allowed: 2, denied: 1 });
		expect(summarize([])).toEqual({ allowed: 0, denied: 0 });
	});

	it('redacts URL credentials defensively at render time', () => {
		expect(redactDestination('https://admin:hunter2@api.internal/v1/x?q=1')).toBe(
			'https://api.internal/v1/x?q=1'
		);
		// The query string survives; only authority userinfo is stripped.
		expect(redactDestination('http://host:8080/p?token=keep-me')).toBe(
			'http://host:8080/p?token=keep-me'
		);
		expect(redactDestination('93.184.216.34:25')).toBe('93.184.216.34:25');
		expect(redactDestination('https://registry.example.com')).toBe('https://registry.example.com');
		// Not a valid RFC 3986 authority, but the last-@ rule keeps secrets out.
		expect(redactDestination('https://a@b@c.example/x')).toBe('https://c.example/x');
	});

	it('labels rule attribution with the deny-side default honestly', () => {
		expect(ruleLabel(decision({ matched_rule: 'rule-9' }))).toBe('rule-9');
		expect(ruleLabel(decision({ matched_rule: null, action: 'deny' }))).toBe('default deny');
		expect(ruleLabel(decision({ matched_rule: null, action: 'allow' }))).toBe('default allow');
	});

	it('summarizes the policy context in one line', () => {
		expect(policySummary({ version: 0, enabled: false, default_action: 'deny' })).toBe(
			'no policy published — enforcement is off'
		);
		expect(policySummary({ version: 3, enabled: true, default_action: 'deny' })).toBe(
			'v3 · enforced · default deny'
		);
		expect(policySummary({ version: 1, enabled: false, default_action: 'allow' })).toBe(
			'v1 · disabled · default allow'
		);
	});

	it('explains the trail RBAC the way the server actually answers', () => {
		expect(trailPermissionNotice({ status: 403 })).toContain('not a member');
		expect(trailPermissionNotice({ status: 404 })).toContain('does not exist');
		expect(trailPermissionNotice({ status: 500 })).toBeNull();
		expect(trailPermissionNotice(new Error('offline'))).toBeNull();
	});
});
