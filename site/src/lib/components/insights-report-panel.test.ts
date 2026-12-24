import { render } from 'svelte/server';
import { describe, expect, it } from 'vitest';
import { ApiError } from '$lib/api/client';
import InsightsReportPanel from './insights-report-panel.svelte';

describe('InsightsReportPanel', () => {
	it('renders an accessible loading state', () => {
		const { body } = render(InsightsReportPanel, {
			props: { title: 'Daily active users', pending: true, loadingText: 'Loading DAUs…' },
		});
		expect(body).toContain('data-state="loading"');
		expect(body).toContain('Loading DAUs');
		expect(body).toContain('role="status"');
	});

	it('renders request errors with the server message and retry action', () => {
		const { body } = render(InsightsReportPanel, {
			props: {
				title: 'User activity',
				error: new Error('offline'),
				onRetry: () => undefined,
			},
		});
		expect(body).toContain('data-state="error"');
		expect(body).toContain('role="alert"');
		expect(body).toContain('Report unavailable');
		expect(body).toContain('offline');
		expect(body).toContain('Try again');
	});

	it('renders empty and data states without conflating them', () => {
		const empty = render(InsightsReportPanel, {
			props: {
				title: 'Connection latency',
				hasData: true,
				empty: true,
				emptyTitle: 'No latency samples',
			},
		});
		expect(empty.body).toContain('data-state="empty"');
		expect(empty.body).toContain('No latency samples');

		const data = render(InsightsReportPanel, {
			props: { title: 'Connection latency', hasData: true, empty: false },
		});
		expect(data.body).toContain('data-state="data"');
		expect(data.body).not.toContain('No latency samples');
	});

	it('renders explicit permission denials and forbidden API responses', () => {
		const denied = render(InsightsReportPanel, {
			props: {
				title: 'Deployment usage',
				permissionDenied: true,
				permissionDescription: 'Requires deployment_config/read.',
			},
		});
		expect(denied.body).toContain('data-state="permission"');
		expect(denied.body).toContain('Permission required');
		expect(denied.body).toContain('deployment_config/read');

		const forbidden = render(InsightsReportPanel, {
			props: {
				title: 'User status counts',
				error: new ApiError(403, { message: 'denied' }),
				permissionDescription: 'Requires user/read.',
			},
		});
		expect(forbidden.body).toContain('data-state="permission"');
		expect(forbidden.body).toContain('Requires user/read.');
	});

	it('covers loading, error, empty, and data states for every report family', () => {
		for (const title of [
			'Deployment usage',
			'Daily active users',
			'User activity',
			'Connection latency',
			'Template insights',
			'User status counts',
		]) {
			expect(
				render(InsightsReportPanel, { props: { title, pending: true } }).body
			).toContain('data-state="loading"');
			expect(
				render(InsightsReportPanel, { props: { title, error: new Error('failed') } }).body
			).toContain('data-state="error"');
			expect(
				render(InsightsReportPanel, {
					props: { title, hasData: true, empty: true },
				}).body
			).toContain('data-state="empty"');
			expect(
				render(InsightsReportPanel, { props: { title, hasData: true } }).body
			).toContain('data-state="data"');
		}
	});

	it('keeps loaded data visible during a refresh error', () => {
		const { body } = render(InsightsReportPanel, {
			props: {
				title: 'Template insights',
				hasData: true,
				error: new Error('refresh failed'),
			},
		});
		expect(body).toContain('data-state="data"');
		expect(body).toContain('Report unavailable');
		expect(body).toContain('refresh failed');
	});

	it('shows an honest notice only while report data is displayed', () => {
		const notice = 'Unknown user rows are auditor-visible only.';
		const data = render(InsightsReportPanel, {
			props: { title: 'User activity', hasData: true, notice },
		});
		expect(data.body).toContain('data-state="data"');
		expect(data.body).toContain('data-notice="true"');
		expect(data.body).toContain(notice);

		// No data, no qualified disclosure: loading, empty, and permission
		// states must not surface a notice about rows they cannot show.
		for (const props of [
			{ title: 'User activity', pending: true },
			{ title: 'User activity', hasData: true, empty: true },
			{ title: 'User activity', permissionDenied: true },
		]) {
			expect(render(InsightsReportPanel, { props: { ...props, notice } }).body).not.toContain(
				'data-notice="true"'
			);
		}
	});
});
