import { describe, expect, it } from 'vitest';
import { ApiError } from './api/client';
import type {
	TemplateInsightsResponse,
	UserActivity,
	UserActivityResponse,
	UserLatency,
	UserLatencyResponse,
} from './api/insights';
import {
	formatLatencyMs,
	hasDauData,
	hasLatencyData,
	hasStatusCountData,
	hasTemplateInsightsData,
	hasUnknownInsightsUsers,
	hasUsageData,
	hasUserActivityData,
	insightsErrorMessage,
	insightsPermissionDenied,
	insightsUserKey,
	insightsUserLabel,
	isUnknownInsightsUser,
	makeInsightsWindow,
	parseInsightsWindow,
	parseTemplateIds,
	statusCountRows,
	UNKNOWN_INSIGHTS_USER_LABEL,
	UNKNOWN_INSIGHTS_USER_NOTE,
	withInsightsFilters,
} from './insights-dashboard';

const end = new Date('2026-01-08T00:00:00.000Z');
const window = makeInsightsWindow(7, end);

function activityResponse(users: UserActivity[] = []): UserActivityResponse {
	return {
		report: {
			start_time: window.startTime,
			end_time: window.endTime,
			template_ids: ['template-id'],
			users,
		},
	};
}

function latencyResponse(users: UserLatency[] = []): UserLatencyResponse {
	return {
		report: {
			start_time: window.startTime,
			end_time: window.endTime,
			template_ids: ['template-id'],
			users,
		},
	};
}

describe('insights windows and filters', () => {
	it('builds a rolling window and parses UTC date inputs', () => {
		expect(window).toEqual({
			startTime: '2026-01-01T00:00:00.000Z',
			endTime: '2026-01-08T00:00:00.000Z',
		});
		expect(parseInsightsWindow('2026-01-01', '2026-01-08')).toEqual({
			startTime: '2026-01-01T00:00:00.000Z',
			endTime: '2026-01-08T23:59:59.999Z',
		});
	});

	it('rejects invalid, reversed, and overlong windows', () => {
		expect(parseInsightsWindow('not-a-date', '2026-01-08')).toBeNull();
		expect(parseInsightsWindow('2026-01-08', '2026-01-01')).toBeNull();
		expect(parseInsightsWindow('2025-01-01', '2026-01-08')).toBeNull();
	});

	it('applies organization/template filters and removes stale filters', () => {
		const filtered = withInsightsFilters(
			{ ...window, organizationId: 'old-org', templateIds: ['old-template'] },
			{ organizationId: ' org-id ', templateIds: [' template-id ', 'template-id', ''] }
		);
		expect(filtered).toEqual({
			...window,
			organizationId: 'org-id',
			templateIds: ['template-id'],
		});
		expect(withInsightsFilters(filtered, {})).toEqual(window);
		expect(parseTemplateIds('one, two,one, ,three')).toEqual(['one', 'two', 'three']);
	});
});

describe('report empty and data states', () => {
	it('distinguishes zero usage and zero DAU series from real data', () => {
		const summary = {
			period_start: window.startTime,
			period_end: window.endTime,
			active_user_count: 0,
			workspace_count: 0,
		};
		expect(hasUsageData(summary)).toBe(false);
		expect(hasUsageData({ ...summary, active_user_count: 2 })).toBe(true);
		expect(hasDauData({ entries: [{ date: '2026-01-01', amount: 0 }], tz_hour_offset: 0 })).toBe(
			false
		);
		expect(hasDauData({ entries: [{ date: '2026-01-01', amount: 3 }], tz_hour_offset: 0 })).toBe(
			true
		);
	});

	it('distinguishes empty and populated user activity and latency reports', () => {
		expect(hasUserActivityData(activityResponse())).toBe(false);
		expect(
			hasUserActivityData(
				activityResponse([
					{
						template_ids: ['template-id'],
						user_id: 'user-id',
						username: 'ada',
						avatar_url: '',
						seconds: 60,
					},
				])
			)
		).toBe(true);
		expect(hasLatencyData(latencyResponse())).toBe(false);
		expect(
			hasLatencyData(
				latencyResponse([
					{
						template_ids: ['template-id'],
						user_id: 'user-id',
						username: 'ada',
						avatar_url: '',
						latency_ms: { p50: 10, p95: 20 },
					},
				])
			)
		).toBe(true);
	});

	it('uses template report activity or intervals for the data state', () => {
		const empty: TemplateInsightsResponse = { interval_reports: [] };
		expect(hasTemplateInsightsData(empty)).toBe(false);
		const withActivity: TemplateInsightsResponse = {
			report: {
				start_time: window.startTime,
				end_time: window.endTime,
				template_ids: ['template-id'],
				active_users: 1,
				usage_total_seconds: 60,
				apps_usage: [],
				parameters_usage: [],
			},
			interval_reports: [],
		};
		expect(hasTemplateInsightsData(withActivity)).toBe(true);
	});

	it('projects status rows without recomputing counts and detects nonzero data', () => {
		const empty = {
			status_counts: {
				active: [{ date: '2026-01-01', count: 0 }],
				suspended: [{ date: '2026-01-01', count: 0 }],
			},
		};
		expect(statusCountRows(empty)).toHaveLength(2);
		expect(hasStatusCountData(empty)).toBe(false);
		expect(
			hasStatusCountData({
				status_counts: { active: [{ date: '2026-01-01', count: 4 }] },
			})
		).toBe(true);
	});
});

describe('insights errors and permission states', () => {
	it('recognizes forbidden responses without hiding other failures', () => {
		const forbidden = new ApiError(403, { message: 'denied' });
		expect(insightsPermissionDenied(forbidden)).toBe(true);
		expect(insightsPermissionDenied(new ApiError(500, { message: 'failed' }))).toBe(false);
		expect(insightsPermissionDenied(new Error('offline'))).toBe(false);
		expect(insightsErrorMessage(forbidden)).toBe('denied');
		expect(insightsErrorMessage(undefined, 'fallback')).toBe('fallback');
	});

	it('does not invent latency values for sentinel or invalid samples', () => {
		expect(formatLatencyMs(12.34)).toBe('12.3 ms');
		expect(formatLatencyMs(-1)).toBe('—');
		expect(formatLatencyMs(Number.NaN)).toBe('—');
	});
});

const NAMED: UserActivity = {
	template_ids: ['template-id'],
	user_id: 'user-id',
	username: 'ada',
	avatar_url: '',
	seconds: 60,
};
const UNKNOWN: UserActivity = {
	template_ids: ['template-id'],
	user_id: null,
	username: null,
	avatar_url: null,
	seconds: 4242,
};

const UNKNOWN_LATENCY: UserLatency = {
	template_ids: ['template-id'],
	user_id: null,
	username: null,
	avatar_url: null,
	latency_ms: { p50: -1, p95: -1 },
};

describe('NULL end-user attribution (0054)', () => {
	it('separates unknown end users from named users', () => {
		expect(isUnknownInsightsUser(NAMED)).toBe(false);
		expect(isUnknownInsightsUser(UNKNOWN)).toBe(true);
		expect(isUnknownInsightsUser(UNKNOWN_LATENCY)).toBe(true);
		expect(hasUnknownInsightsUsers([NAMED, UNKNOWN])).toBe(true);
		expect(hasUnknownInsightsUsers([NAMED])).toBe(false);
		expect(hasUnknownInsightsUsers([])).toBe(false);
	});

	it('labels the explicit unknown bucket and never a fallback identity', () => {
		expect(insightsUserLabel(UNKNOWN)).toBe(UNKNOWN_INSIGHTS_USER_LABEL);
		expect(insightsUserLabel(NAMED)).toBe('ada');
		// A named row without a recorded username shows its own id, never an
		// owner stand-in; attribution decides — a row with a username but no
		// user_id is still the unknown bucket.
		expect(insightsUserLabel({ user_id: 'user-id', username: null })).toBe('user-id');
		expect(insightsUserLabel({ user_id: null, username: 'ada' })).toBe(
			UNKNOWN_INSIGHTS_USER_LABEL
		);
		expect(UNKNOWN_INSIGHTS_USER_NOTE).toContain('attribution');
	});

	it('keys unknown rows stably without null or collisions', () => {
		const secondUnknown = { ...UNKNOWN, seconds: 7 };
		const keys = [
			insightsUserKey(NAMED, 0),
			insightsUserKey(UNKNOWN, 1),
			insightsUserKey(secondUnknown, 2),
		];
		expect(keys).toEqual(['user-id', 'unknown-user:1', 'unknown-user:2']);
		expect(new Set(keys).size).toBe(3);
		// The same report always produces the same keys (render stability).
		expect(insightsUserKey(UNKNOWN, 1)).toBe('unknown-user:1');
	});

	it('keeps unknown-bucket totals as the server recorded them', () => {
		// The unknown row's seconds pass through untouched — not merged into
		// named rows, not dropped, and an unknown-only report is still data.
		const mixed = activityResponse([NAMED, UNKNOWN]);
		expect(mixed.report.users.find((user) => user.user_id === null)?.seconds).toBe(4242);
		expect(mixed.report.users.find((user) => user.user_id !== null)?.seconds).toBe(60);
		expect(hasUserActivityData(activityResponse([UNKNOWN]))).toBe(true);
		expect(hasLatencyData(latencyResponse([UNKNOWN_LATENCY]))).toBe(true);
	});

	it('empty reports stay empty with or without attribution support', () => {
		expect(hasUserActivityData(activityResponse())).toBe(false);
		expect(hasUnknownInsightsUsers(activityResponse().report.users)).toBe(false);
		expect(hasLatencyData(latencyResponse())).toBe(false);
	});

	it('keeps filters and query windows independent of report attribution', () => {
		// Query keys carry only window/filter state: reports containing
		// unknown users must not change what is requested, and building the
		// same window twice yields an identical (deep-equal) key payload.
		const filtered = withInsightsFilters(window, { organizationId: 'org-id' });
		expect(withInsightsFilters(window, { organizationId: 'org-id' })).toEqual(filtered);
		expect(Object.keys(filtered).sort()).toEqual(['endTime', 'organizationId', 'startTime']);
		// Re-applying filters after a report arrived (unknown rows included)
		// reproduces exactly the previous window — cache keys stay stable.
		expect(withInsightsFilters(filtered, { organizationId: 'org-id' })).toEqual(filtered);
		expect(withInsightsFilters(filtered, {})).toEqual(window);
	});
});
