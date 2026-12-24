import { api } from './client';
import type { InsightsSummary } from './types.gen';

export interface DauEntry {
	date: string;
	amount: number;
}

export interface DausResponse {
	entries: DauEntry[];
	tz_hour_offset: number;
}

export interface UserActivity {
	template_ids: string[];
	/**
	 * End-user attribution (migration 0054): null is an *unknown* end user
	 * — a connection-audit row no attach grant attributed. Never a stand-in
	 * for the workspace owner; unknown rows are auditor/site-scope-only.
	 */
	user_id: string | null;
	username: string | null;
	avatar_url: string | null;
	seconds: number;
}

export interface UserActivityResponse {
	report: {
		start_time: string;
		end_time: string;
		template_ids: string[];
		users: UserActivity[];
	};
}

export interface ConnectionLatency {
	p50: number;
	p95: number;
}

export interface UserLatency {
	template_ids: string[];
	/**
	 * End-user attribution (migration 0054): null is an *unknown* end user.
	 * Never substituted with the workspace owner; auditor/site-scope-only.
	 */
	user_id: string | null;
	username: string | null;
	avatar_url: string | null;
	latency_ms: ConnectionLatency;
}

export interface UserLatencyResponse {
	report: {
		start_time: string;
		end_time: string;
		template_ids: string[];
		users: UserLatency[];
	};
}

export interface TemplateAppUsage {
	template_ids: string[];
	method: string;
	display_name: string;
	slug: string;
	icon: string;
	seconds: number;
	times_used: number;
	seconds_is_upper_bound?: boolean;
}

export interface TemplateParameterValue {
	value: string;
	count: number;
}

export interface TemplateParameterUsage {
	template_ids: string[];
	display_name: string;
	name: string;
	type: string;
	description: string;
	options?: unknown[];
	values: TemplateParameterValue[];
}

export interface TemplateInsightsReport {
	start_time: string;
	end_time: string;
	template_ids: string[];
	active_users: number;
	usage_total_seconds: number;
	apps_usage: TemplateAppUsage[];
	parameters_usage: TemplateParameterUsage[];
}

export interface TemplateInsightsIntervalReport {
	start_time: string;
	end_time: string;
	template_ids: string[];
	interval: 'day' | 'week';
	active_users: number;
}

export interface TemplateInsightsResponse {
	report?: TemplateInsightsReport;
	interval_reports?: TemplateInsightsIntervalReport[];
}

export interface UserStatusChangeCount {
	date: string;
	count: number;
}

export interface UserStatusCountsResponse {
	status_counts: Record<string, UserStatusChangeCount[]>;
}

export interface InsightsWindow {
	startTime: string;
	endTime: string;
	templateIds?: string[];
	organizationId?: string;
}

/** The usage route expresses its window as an offset plus whole-day width. */
export interface UsageInsightsWindow {
	startTime: string;
	endTime: string;
	organizationId?: string;
}

function windowParams(window: InsightsWindow): URLSearchParams {
	const params = new URLSearchParams({
		start_time: window.startTime,
		end_time: window.endTime,
	});
	if (window.templateIds?.length) params.set('template_ids', window.templateIds.join(','));
	if (window.organizationId) params.set('organization_id', window.organizationId);
	return params;
}

export function getDaus(
	window: Omit<InsightsWindow, 'templateIds'> & { tzOffset?: number } = {
		startTime: new Date(Date.now() - 60 * 86_400_000).toISOString(),
		endTime: new Date().toISOString(),
	}
): Promise<DausResponse> {
	const params = windowParams(window);
	if (window.tzOffset !== undefined) params.set('tz_offset', String(window.tzOffset));
	return api<DausResponse>(`/insights/daus?${params}`);
}

/**
 * `GET /insights/usage` uses `offset` and `width_days` rather than the
 * start/end pair used by the other reports. Round up so a date-input window
 * that ends later in the day still includes its final day.
 */
export function getUsageInsights(window: UsageInsightsWindow): Promise<InsightsSummary> {
	const params = new URLSearchParams();
	const start = Date.parse(window.startTime);
	const end = Date.parse(window.endTime);
	if (Number.isFinite(start) && Number.isFinite(end) && end >= start) {
		params.set('offset', window.startTime);
		params.set('width_days', String(Math.max(1, Math.ceil((end - start) / 86_400_000))));
	}
	if (window.organizationId) params.set('organization_id', window.organizationId);
	return api<InsightsSummary>(`/insights/usage?${params}`);
}

export function getUserActivityInsights(window: InsightsWindow): Promise<UserActivityResponse> {
	return api<UserActivityResponse>(`/insights/user-activity?${windowParams(window)}`);
}

export function getUserLatencyInsights(window: InsightsWindow): Promise<UserLatencyResponse> {
	return api<UserLatencyResponse>(`/insights/user-latency?${windowParams(window)}`);
}

export function getTemplateInsights(
	window: InsightsWindow & { interval?: 'day' | 'week'; sections?: string[] }
): Promise<TemplateInsightsResponse> {
	const params = windowParams(window);
	params.set('interval', window.interval ?? 'day');
	params.set('sections', (window.sections ?? ['report', 'interval_reports']).join(','));
	return api<TemplateInsightsResponse>(`/insights/templates?${params}`);
}

export function getUserStatusCounts(
	window: Omit<InsightsWindow, 'templateIds'> & { timezone?: string; tzOffset?: number } = {
		startTime: new Date(Date.now() - 60 * 86_400_000).toISOString(),
		endTime: new Date().toISOString(),
	}
): Promise<UserStatusCountsResponse> {
	const params = windowParams(window);
	if (window.timezone) params.set('timezone', window.timezone);
	if (window.tzOffset !== undefined) params.set('tz_offset', String(window.tzOffset));
	return api<UserStatusCountsResponse>(`/insights/user-status-counts?${params}`);
}
