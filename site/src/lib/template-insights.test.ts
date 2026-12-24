import { describe, expect, it } from 'vitest';
import type {
	TemplateInsightsResponse,
	UserActivityResponse,
	UserLatencyResponse,
} from './api/insights';
import { formatObservedSeconds, templateInsightsViewState } from './template-insights';

const emptyInsights: TemplateInsightsResponse = { interval_reports: [] };
const emptyLatency: UserLatencyResponse = {
	report: {
		start_time: '2026-01-01T00:00:00Z',
		end_time: '2026-01-08T00:00:00Z',
		template_ids: [],
		users: [],
	},
};

function input(overrides: Partial<Parameters<typeof templateInsightsViewState>[0]> = {}) {
	return {
		templatePending: false,
		templateError: undefined,
		hasTemplate: true,
		insightsPending: false,
		insightsError: undefined,
		latencyPending: false,
		latencyError: undefined,
		insights: emptyInsights,
		latency: emptyLatency,
		...overrides,
	};
}

describe('template insights view states', () => {
	it('distinguishes loading, errors, and empty data', () => {
		expect(templateInsightsViewState(input({ insightsPending: true }))).toBe('loading');
		expect(templateInsightsViewState(input({ insightsError: new Error('failed') }))).toBe('error');
		expect(templateInsightsViewState(input({ hasTemplate: false }))).toBe('empty');
		expect(templateInsightsViewState(input())).toBe('empty');
	});

	it('uses real report activity or latency samples for the ready state', () => {
		const withActivity: TemplateInsightsResponse = {
			report: {
				start_time: '2026-01-01T00:00:00Z',
				end_time: '2026-01-08T00:00:00Z',
				template_ids: ['template-id'],
				active_users: 1,
				usage_total_seconds: 60,
				apps_usage: [],
				parameters_usage: [],
			},
			interval_reports: [],
		};
		expect(templateInsightsViewState(input({ insights: withActivity }))).toBe('ready');
		const withLatency: UserLatencyResponse = {
			...emptyLatency,
			report: {
				...emptyLatency.report,
				users: [
					{
						template_ids: ['template-id'],
						user_id: 'user-id',
						username: 'ada',
						avatar_url: '',
						latency_ms: { p50: 10, p95: 20 },
					},
				],
			},
		};
		expect(templateInsightsViewState(input({ latency: withLatency }))).toBe('ready');
	});

	it('includes user activity in loading, error, empty, and ready states', () => {
		expect(templateInsightsViewState(input({ activityPending: true }))).toBe('loading');
		expect(
			templateInsightsViewState(input({ activityError: new Error('activity failed') }))
		).toBe('error');
		const activity: UserActivityResponse = {
			report: {
				start_time: '2026-01-01T00:00:00Z',
				end_time: '2026-01-08T00:00:00Z',
				template_ids: ['template-id'],
				users: [
					{
						template_ids: ['template-id'],
						user_id: 'user-id',
						username: 'ada',
						avatar_url: '',
						seconds: 60,
					},
				],
			},
		};
		expect(templateInsightsViewState(input({ activity }))).toBe('ready');
	});

	it('formats observed durations without inventing precision', () => {
		expect(formatObservedSeconds(59)).toBe('59s');
		expect(formatObservedSeconds(60)).toBe('1m');
		expect(formatObservedSeconds(5_400)).toBe('1h 30m');
	});
});
