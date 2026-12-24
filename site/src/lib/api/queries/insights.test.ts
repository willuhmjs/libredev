import { describe, expect, it, vi } from 'vitest';

// The query factories only need queryOptions at runtime. Stubbing the barrel
// keeps these node tests independent of Svelte component loading.
vi.mock('@tanstack/svelte-query', () => ({ queryOptions: (options: unknown) => options }));
vi.mock('../insights', () => ({
	getDaus: vi.fn(async () => ({ entries: [] })),
	getTemplateInsights: vi.fn(async () => ({})),
	getUsageInsights: vi.fn(async () => ({})),
	getUserActivityInsights: vi.fn(async () => ({ report: { users: [] } })),
	getUserLatencyInsights: vi.fn(async () => ({ report: { users: [] } })),
	getUserStatusCounts: vi.fn(async () => ({ status_counts: {} })),
}));

import {
	getDaus,
	getTemplateInsights,
	getUsageInsights,
	getUserActivityInsights,
	getUserLatencyInsights,
	getUserStatusCounts,
} from '../insights';
import {
	dausQueryOptions,
	invalidateInsightsQueries,
	insightsKeys,
	templateInsightsQueryOptions,
	templateLatencyQueryOptions,
	templateReportQueryOptions,
	templateUserActivityQueryOptions,
	usageInsightsQueryOptions,
	userActivityQueryOptions,
	userLatencyQueryOptions,
	userStatusCountsQueryOptions,
} from './insights';

const deploymentWindow = {
	startTime: '2026-01-01T00:00:00.000Z',
	endTime: '2026-01-08T00:00:00.000Z',
	organizationId: 'org-id',
};
const reportWindow = { ...deploymentWindow, templateIds: ['template-id'] };

describe('insights query factories', () => {
	it('keys and fetches the usage summary with its adapted window', async () => {
		const options = usageInsightsQueryOptions(deploymentWindow);
		expect(options.queryKey).toEqual(insightsKeys.usage(deploymentWindow));
		expect(options.enabled).toBe(true);
		await options.queryFn({} as never);
		expect(getUsageInsights).toHaveBeenCalledWith(deploymentWindow);
	});

	it('keys and fetches DAUs with timezone and organization scope', async () => {
		const window = { ...deploymentWindow, tzOffset: -5 };
		const options = dausQueryOptions(window);
		expect(options.queryKey).toEqual(insightsKeys.daus(window));
		await options.queryFn({} as never);
		expect(getDaus).toHaveBeenCalledWith(window);
	});

	it('keys and fetches user activity with template filters', async () => {
		const options = userActivityQueryOptions(reportWindow);
		expect(options.queryKey).toEqual(insightsKeys.userActivity(reportWindow));
		await options.queryFn({} as never);
		expect(getUserActivityInsights).toHaveBeenCalledWith(reportWindow);
	});

	it('keys and fetches latency independently from activity', async () => {
		const options = userLatencyQueryOptions(reportWindow);
		expect(options.queryKey).toEqual(insightsKeys.latency(reportWindow));
		await options.queryFn({} as never);
		expect(getUserLatencyInsights).toHaveBeenCalledWith(reportWindow);
		expect(options.queryKey).not.toEqual(userActivityQueryOptions(reportWindow).queryKey);
	});

	it('keys and fetches unscoped template reports through the server scope', async () => {
		const options = templateReportQueryOptions(reportWindow);
		expect(options.queryKey).toEqual(insightsKeys.templates(reportWindow));
		await options.queryFn({} as never);
		expect(getTemplateInsights).toHaveBeenCalledWith(reportWindow);
	});

	it('keys and fetches status counts with timezone scope', async () => {
		const window = { ...deploymentWindow, timezone: 'UTC' };
		const options = userStatusCountsQueryOptions(window);
		expect(options.queryKey).toEqual(insightsKeys.statusCounts(window));
		await options.queryFn({} as never);
		expect(getUserStatusCounts).toHaveBeenCalledWith(window);
	});

	it('retains template detail keys and scopes all three detail reports', async () => {
		const insights = templateInsightsQueryOptions('template-id', deploymentWindow);
		const latency = templateLatencyQueryOptions('template-id', deploymentWindow);
		const activity = templateUserActivityQueryOptions('template-id', deploymentWindow);
		expect(insights.queryKey).toEqual([
			'insights',
			'templates',
			'template-id',
			deploymentWindow,
		]);
		expect(latency.queryKey[2]).toBe('template-id');
		expect(activity.queryKey).toEqual(
			insightsKeys.userActivity({ ...deploymentWindow, templateIds: ['template-id'] })
		);
		await insights.queryFn({} as never);
		await latency.queryFn({} as never);
		await activity.queryFn({} as never);
		expect(getTemplateInsights).toHaveBeenCalledWith({
			...deploymentWindow,
			templateIds: ['template-id'],
		});
		expect(getUserLatencyInsights).toHaveBeenCalledWith({
			...deploymentWindow,
			templateIds: ['template-id'],
		});
		expect(getUserActivityInsights).toHaveBeenCalledWith({
			...deploymentWindow,
			templateIds: ['template-id'],
		});
	});

	it('disables detail queries without a template and honors permission gates', () => {
		expect(templateInsightsQueryOptions(undefined, deploymentWindow).enabled).toBe(false);
		expect(templateLatencyQueryOptions(undefined, deploymentWindow).enabled).toBe(false);
		expect(templateUserActivityQueryOptions(undefined, deploymentWindow).enabled).toBe(false);
		expect(dausQueryOptions(deploymentWindow, false).enabled).toBe(false);
		expect(userStatusCountsQueryOptions(deploymentWindow, false).enabled).toBe(false);
		expect(usageInsightsQueryOptions(deploymentWindow, false).enabled).toBe(false);
	});

	it('uses distinct cache entries for different windows and filters', () => {
		expect(dausQueryOptions(deploymentWindow).queryKey).not.toEqual(
			dausQueryOptions({ ...deploymentWindow, tzOffset: 1 }).queryKey
		);
		expect(userActivityQueryOptions(reportWindow).queryKey).not.toEqual(
			userActivityQueryOptions({ ...reportWindow, organizationId: 'other-org' }).queryKey
		);
		expect(templateReportQueryOptions(reportWindow).queryKey).not.toEqual(
			templateReportQueryOptions({ ...reportWindow, templateIds: ['other-template'] }).queryKey
		);
	});

	it('invalidates all report families through the shared insights prefix', async () => {
		const invalidateQueries = vi.fn(async () => undefined);
		await invalidateInsightsQueries({ invalidateQueries } as never);
		expect(invalidateQueries).toHaveBeenCalledWith({ queryKey: ['insights'] });
	});
});
