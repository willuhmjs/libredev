import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');

describe('template insights route', () => {
	it('keeps template and latency queries and adds user activity', () => {
		for (const factory of [
			'templateInsightsQueryOptions',
			'templateLatencyQueryOptions',
			'templateUserActivityQueryOptions',
		]) {
			expect(page).toContain(factory);
		}
		expect(page).toContain('title="User activity"');
		expect(page).toContain('activityUsers');
	});

	it('includes activity in accessible loading, error, empty, and ready states', () => {
		for (const contract of [
			'activityPending: activity.isPending',
			'activityError: activity.error',
			'activity: activity.data',
			'empty={!hasUserActivityData(activity.data)}',
			'Loading template insights',
			'Insights unavailable',
			'No insights for this period',
		]) {
			expect(page).toContain(contract);
		}
	});

	it('presents permission failures distinctly', () => {
		expect(page).toContain('insightsPermissionDenied');
		expect(page).toContain("permissionRequired ? 'Permission required'");
		expect(page).toContain('template/read access');
	});

	it('invalidates report queries from the refresh action', () => {
		expect(page).toContain('invalidateInsightsQueries(queryClient)');
		expect(page).toContain('Refresh insights');
		expect(page).toContain('onRetry={() => void refresh()}');
	});

	it('displays unknown end users honestly without any owner fallback', () => {
		// Post-0054, NULL attribution renders through the shared insights
		// helpers: explicit Unknown user label, honest subtitle instead of
		// a fabricated id, collision-free keys, and the auditor-only
		// disclosure on the latency section and activity panel.
		for (const contract of [
			'insightsUserKey(user, index)',
			'insightsUserLabel(user)',
			'UNKNOWN_INSIGHTS_USER_NOTE',
			'hasUnknownInsightsUsers(activityUsers)',
			'hasUnknownInsightsUsers(latencyUsers)',
			'UNKNOWN_INSIGHTS_VISIBILITY_NOTE',
			'notice={activityNotice}',
			'data-notice="true"',
		]) {
			expect(page).toContain(contract);
		}
		// No raw username interpolation remains: nothing renders an identity
		// the server did not attribute.
		expect(page).not.toContain('{user.username}');
	});
});
