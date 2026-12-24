import type {
	TemplateInsightsResponse,
	UserActivityResponse,
	UserLatencyResponse,
} from './api/insights';

export type TemplateInsightsViewState = 'loading' | 'error' | 'empty' | 'ready';

export interface TemplateInsightsViewInput {
	templatePending: boolean;
	templateError: unknown;
	hasTemplate: boolean;
	insightsPending: boolean;
	insightsError: unknown;
	latencyPending: boolean;
	latencyError: unknown;
	activityPending?: boolean;
	activityError?: unknown;
	insights?: TemplateInsightsResponse;
	latency?: UserLatencyResponse;
	activity?: UserActivityResponse;
}

export function templateInsightsViewState(
	input: TemplateInsightsViewInput
): TemplateInsightsViewState {
	if (
		input.templatePending ||
		input.insightsPending ||
		input.latencyPending ||
		input.activityPending
	)
		return 'loading';
	if (input.templateError || input.insightsError || input.latencyError || input.activityError)
		return 'error';
	if (!input.hasTemplate) return 'empty';
	const report = input.insights?.report;
	const hasActivity = Boolean(
		report &&
		(report.active_users > 0 ||
			report.usage_total_seconds > 0 ||
			report.apps_usage.length > 0 ||
			report.parameters_usage.length > 0 ||
			input.insights?.interval_reports?.some((interval) => interval.active_users > 0))
	);
	const hasLatency = Boolean(input.latency?.report.users.length);
	const hasUserActivity = Boolean(input.activity?.report.users.length);
	return hasActivity || hasLatency || hasUserActivity ? 'ready' : 'empty';
}

export function formatObservedSeconds(seconds: number): string {
	const minutes = Math.floor(seconds / 60);
	const hours = Math.floor(minutes / 60);
	if (hours > 0) return `${hours}h ${minutes % 60}m`;
	if (minutes > 0) return `${minutes}m`;
	return `${seconds}s`;
}
