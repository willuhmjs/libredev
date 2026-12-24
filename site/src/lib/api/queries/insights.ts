import { queryOptions, type QueryClient } from '@tanstack/svelte-query';
import {
	getDaus,
	getTemplateInsights,
	getUsageInsights,
	getUserActivityInsights,
	getUserLatencyInsights,
	getUserStatusCounts,
	type InsightsWindow,
	type UsageInsightsWindow,
} from '../insights';

export type DauInsightsWindow = Omit<InsightsWindow, 'templateIds'> & { tzOffset?: number };
export type UserStatusInsightsWindow = Omit<InsightsWindow, 'templateIds'> & {
	timezone?: string;
	tzOffset?: number;
};

/**
 * Every report key contains its complete window and filters. In particular,
 * changing a date, organization, or template must not reuse another report's
 * cached response.
 */
export const insightsKeys = {
	all: ['insights'] as const,
	usage: (window: UsageInsightsWindow) => [...insightsKeys.all, 'usage', window] as const,
	daus: (window: DauInsightsWindow) => [...insightsKeys.all, 'daus', window] as const,
	userActivity: (window: InsightsWindow) =>
		[...insightsKeys.all, 'user-activity', window] as const,
	latency: (window: InsightsWindow) => [...insightsKeys.all, 'latency', window] as const,
	templates: (window: InsightsWindow) => [...insightsKeys.all, 'templates', window] as const,
	statusCounts: (window: UserStatusInsightsWindow) =>
		[...insightsKeys.all, 'status-counts', window] as const,
};

export const usageInsightsQueryOptions = (window: UsageInsightsWindow, enabled = true) =>
	queryOptions({
		queryKey: insightsKeys.usage(window),
		queryFn: () => getUsageInsights(window),
		enabled,
		retry: 0,
	});

export const dausQueryOptions = (window: DauInsightsWindow, enabled = true) =>
	queryOptions({
		queryKey: insightsKeys.daus(window),
		queryFn: () => getDaus(window),
		enabled,
		retry: 0,
	});

export const userActivityQueryOptions = (window: InsightsWindow, enabled = true) =>
	queryOptions({
		queryKey: insightsKeys.userActivity(window),
		queryFn: () => getUserActivityInsights(window),
		enabled,
		retry: 0,
	});

export const userLatencyQueryOptions = (window: InsightsWindow, enabled = true) =>
	queryOptions({
		queryKey: insightsKeys.latency(window),
		queryFn: () => getUserLatencyInsights(window),
		enabled,
		retry: 0,
	});

/** Unscoped template report; the server applies per-template read scope. */
export const templateReportQueryOptions = (window: InsightsWindow, enabled = true) =>
	queryOptions({
		queryKey: insightsKeys.templates(window),
		queryFn: () => getTemplateInsights(window),
		enabled,
		retry: 0,
	});

export const userStatusCountsQueryOptions = (window: UserStatusInsightsWindow, enabled = true) =>
	queryOptions({
		queryKey: insightsKeys.statusCounts(window),
		queryFn: () => getUserStatusCounts(window),
		enabled,
		retry: 0,
	});

/**
 * Template-detail compatibility factories. Their original key shape and
 * disabled-until-template-id behavior are retained for existing callers.
 */
export const templateInsightsQueryOptions = (
	templateId: string | undefined,
	window: InsightsWindow,
	enabled = true
) =>
	queryOptions({
		queryKey: ['insights', 'templates', templateId ?? '', window] as const,
		queryFn: () => getTemplateInsights({ ...window, templateIds: templateId ? [templateId] : [] }),
		enabled: enabled && Boolean(templateId),
		retry: 0,
	});

export const templateLatencyQueryOptions = (
	templateId: string | undefined,
	window: InsightsWindow,
	enabled = true
) =>
	queryOptions({
		queryKey: ['insights', 'latency', templateId ?? '', window] as const,
		queryFn: () =>
			getUserLatencyInsights({ ...window, templateIds: templateId ? [templateId] : [] }),
		enabled: enabled && Boolean(templateId),
		retry: 0,
	});

export const templateUserActivityQueryOptions = (
	templateId: string | undefined,
	window: InsightsWindow,
	enabled = true
) =>
	userActivityQueryOptions(
		{ ...window, templateIds: templateId ? [templateId] : [] },
		enabled && Boolean(templateId)
	);

/** Invalidate every report window, including the legacy usage summary key. */
export function invalidateInsightsQueries(queryClient: QueryClient): Promise<void> {
	return queryClient.invalidateQueries({ queryKey: insightsKeys.all });
}

// Singular/plural aliases keep the factories convenient for callers that use
// the API function names rather than the report labels.
export const dauQueryOptions = dausQueryOptions;
export const userActivityInsightsQueryOptions = userActivityQueryOptions;
export const userLatencyInsightsQueryOptions = userLatencyQueryOptions;
export const statusCountsQueryOptions = userStatusCountsQueryOptions;
