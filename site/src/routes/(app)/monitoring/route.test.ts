import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');

describe('monitoring insights dashboard', () => {
	it('drives all six existing report families through query factories', () => {
		for (const factory of [
			'usageInsightsQueryOptions',
			'dausQueryOptions',
			'userActivityQueryOptions',
			'userLatencyQueryOptions',
			'templateReportQueryOptions',
			'userStatusCountsQueryOptions',
		]) {
			expect(page).toContain(factory);
		}
		expect(page).not.toContain('Charts land with the metrics pipeline');
	});

	it('forwards UTC windows, organization, and template filters', () => {
		for (const contract of [
			'parseInsightsWindow',
			'withInsightsFilters',
			'parseTemplateIds',
			'organizationDraft',
			'templateDraft',
			'tzOffset: 0',
			"timezone: 'UTC'",
		]) {
			expect(page).toContain(contract);
		}
	});

	it('gates administrative reports and presents template scope permission errors', () => {
		expect(page).toContain("resource: 'deployment_config'");
		expect(page).toContain("resource: 'user'");
		expect(page).toContain('permissionPending={deploymentPermission.isPending}');
		expect(page).toContain(
			'permissionPending={userPermission.isPending && !statusOrganizationScoped}'
		);
		expect(page).toContain('permissionDescription="Template/read access');
	});

	it('renders loading, error, empty, and data panels for every report', () => {
		expect(page.match(/<InsightsReportPanel/g)).toHaveLength(6);
		for (const state of [
			'pending={usage.isPending}',
			'pending={daus.isPending}',
			'pending={activity.isPending}',
			'pending={latency.isPending}',
			'pending={templates.isPending}',
			'pending={statuses.isPending}',
			'hasData={Boolean(usage.data)}',
			'hasData={Boolean(daus.data)}',
			'hasData={Boolean(activity.data)}',
			'hasData={Boolean(latency.data)}',
			'hasData={Boolean(templates.data)}',
			'hasData={Boolean(statuses.data)}',
			'empty={!hasUsageData(usage.data)}',
			'empty={!hasDauData(daus.data)}',
			'empty={!hasUserActivityData(activity.data)}',
			'empty={!hasLatencyData(latency.data)}',
			'empty={!hasTemplateInsightsData(templates.data)}',
			'empty={!hasStatusCountData(statuses.data)}',
		]) {
			expect(page).toContain(state);
		}
	});

	it('invalidates the shared report cache on refresh and retry', () => {
		expect(page).toContain('invalidateInsightsQueries(queryClient)');
		expect(page).toContain('onRetry={() => void refresh()}');
	});

	it('keeps the connection log destination', () => {
		expect(page).toContain("resolve('/(app)/monitoring/connection-log')");
		expect(page).toContain('Connection log');
	});

	it('links the read-only mesh coordinator debug view', () => {
		expect(page).toContain("resolve('/(app)/monitoring/coordinator')");
		expect(page).toContain('Mesh coordinator');
		expect(page).toContain('Requires deployment read permission');
	});

	it('displays unknown end users honestly without any owner fallback', () => {
		// Per-user tables bucket NULL attribution explicitly (0054): the
		// shared helpers own the label, the honest subtitle, and a
		// collision-free non-null key, and both panels disclose the
		// auditor-only visibility when unknown rows are present.
		for (const contract of [
			'insightsUserKey(user, index)',
			'insightsUserLabel(user)',
			'UNKNOWN_INSIGHTS_USER_NOTE',
			'hasUnknownInsightsUsers(activityUsers)',
			'hasUnknownInsightsUsers(latencyUsers)',
			'UNKNOWN_INSIGHTS_VISIBILITY_NOTE',
			'notice={activityNotice}',
			'notice={latencyNotice}',
		]) {
			expect(page).toContain(contract);
		}
		// No raw `user.username`/`user.user_id` interpolation remains in the
		// per-user tables (the only fallback is the explicit unknown bucket).
		expect(page).not.toContain('{user.username}');
	});
});
