<script lang="ts">
	import { page } from '$app/stores';
	import { useQueryClient } from '@tanstack/svelte-query';
	import type { User } from '$lib/api/types.gen';
	import {
		invalidateInsightsQueries,
		templateInsightsQueryOptions,
		templateLatencyQueryOptions,
		templateUserActivityQueryOptions,
	} from '$lib/api/queries/insights';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Button from '$lib/components/ui/button.svelte';
	import InsightsReportPanel from '$lib/components/insights-report-panel.svelte';
	import { useTemplateIdentity } from '$lib/template-identity.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { formatObservedSeconds, templateInsightsViewState } from '$lib/template-insights';
	import {
		hasUnknownInsightsUsers,
		hasUserActivityData,
		insightsPermissionDenied,
		insightsUserKey,
		insightsUserLabel,
		UNKNOWN_INSIGHTS_USER_NOTE,
		UNKNOWN_INSIGHTS_VISIBILITY_NOTE,
	} from '$lib/insights-dashboard';

	const queryClient = useQueryClient();
	const identity = useTemplateIdentity($page.data.me as User | null | undefined);
	// Strict organization-scoped lookup: insights are always read against the
	// resolved row's id, never a same-named template in another organization.
	const template = reactiveQuery(() => identity.byName());
	const endTime = $state(new Date().toISOString());
	const startTime = $derived(
		new Date(Date.parse(endTime) - 30 * 24 * 60 * 60 * 1000).toISOString()
	);
	const window = $derived({ startTime, endTime });
	const insights = reactiveQuery(() => templateInsightsQueryOptions(template.data?.id, window));
	const latency = reactiveQuery(() => templateLatencyQueryOptions(template.data?.id, window));
	const activity = reactiveQuery(() =>
		templateUserActivityQueryOptions(template.data?.id, window)
	);
	const report = $derived(insights.data?.report);
	const intervals = $derived(insights.data?.interval_reports ?? []);
	const latencyUsers = $derived(latency.data?.report.users ?? []);
	const activityUsers = $derived(activity.data?.report.users ?? []);
	// Per-user sections may include unknown end-user rows (0054); label them
	// honestly and disclose their auditor-only scope.
	const activityNotice = $derived(
		hasUnknownInsightsUsers(activityUsers) ? UNKNOWN_INSIGHTS_VISIBILITY_NOTE : undefined
	);
	const latencyNotice = $derived(
		hasUnknownInsightsUsers(latencyUsers) ? UNKNOWN_INSIGHTS_VISIBILITY_NOTE : undefined
	);
	const refreshing = $derived(
		template.isFetching || insights.isFetching || latency.isFetching || activity.isFetching
	);
	const viewState = $derived(
		templateInsightsViewState({
			templatePending: template.isPending,
			templateError: template.error,
			hasTemplate: Boolean(template.data),
			insightsPending: insights.isPending,
			insightsError: insights.error,
			latencyPending: latency.isPending,
			latencyError: latency.error,
			activityPending: activity.isPending,
			activityError: activity.error,
			insights: insights.data,
			latency: latency.data,
			activity: activity.data,
		})
	);
	const errorMessage = $derived(
		template.error instanceof Error
			? template.error.message
			: insights.error instanceof Error
				? insights.error.message
				: latency.error instanceof Error
					? latency.error.message
					: activity.error instanceof Error
						? activity.error.message
						: 'Could not load template insights.'
	);
	const permissionRequired = $derived(
		[template.error, insights.error, latency.error, activity.error].some((error) =>
			insightsPermissionDenied(error)
		)
	);

	async function refresh(): Promise<void> {
		await invalidateInsightsQueries(queryClient);
	}
</script>

<div class="flex flex-wrap items-start justify-between gap-3">
	<div>
		<h2 class="text-content text-base font-semibold">Insights</h2>
		<p class="text-content-muted mt-1 text-sm">
			Recorded usage, active users, apps, parameters, and connection latency for this template.
		</p>
	</div>
	<Button variant="outline" size="sm" loading={refreshing} onclick={() => void refresh()}>
		Refresh insights
	</Button>
</div>
<p class="text-content-muted mt-2 text-xs">
	Durations include closed sessions only. Latency percentiles use recorded agent samples.
</p>

{#if identity.resolving}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading template insights…</p>
{:else if identity.missing}
	<div class="mt-5">
		<EmptyState
			title="No organization selected"
			description="This template address needs an organization to resolve. Pick one in the organization switcher, or open the template from the templates list."
		/>
	</div>
{:else if viewState === 'loading'}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading template insights…</p>
{:else if viewState === 'error'}
	<div class="mt-5" role="alert">
		<EmptyState
			title={permissionRequired ? 'Permission required' : 'Insights unavailable'}
			description={permissionRequired
				? 'You do not have template/read access to this template’s insights.'
				: errorMessage}
		/>
	</div>
{:else if viewState === 'empty'}
	<div class="mt-5">
		<EmptyState
			title="No insights for this period"
			description="There are no recorded sessions, user activity, active-user intervals, or latency samples for this template in the last 30 days."
		/>
	</div>
{:else}
	{#if report}
		<div class="mt-5 grid gap-4 md:grid-cols-3">
			<Card class="p-4">
				<h3 class="text-content-muted text-sm">Active users</h3>
				<p class="font-code mt-2 text-2xl">{report.active_users}</p>
			</Card>
			<Card class="p-4">
				<h3 class="text-content-muted text-sm">Observed session time</h3>
				<p class="font-code mt-2 text-2xl">{formatObservedSeconds(report.usage_total_seconds)}</p>
			</Card>
			<Card class="p-4">
				<h3 class="text-content-muted text-sm">Reported apps</h3>
				<p class="font-code mt-2 text-2xl">{report.apps_usage.length}</p>
			</Card>
		</div>

		{#if intervals.length > 0}
			<section class="mt-6">
				<h3 class="text-content text-sm font-semibold">Active users by interval</h3>
				<div class="mt-2 overflow-x-auto">
					<table class="w-full text-left text-sm">
						<thead>
							<tr class="text-content-muted"><th>Start</th><th>End</th><th>Active users</th></tr>
						</thead>
						<tbody>
							{#each intervals as interval (interval.start_time)}
								<tr class="border-line border-t">
									<td class="py-2">{interval.start_time}</td>
									<td class="py-2">{interval.end_time}</td>
									<td class="font-code py-2">{interval.active_users}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			</section>
		{/if}

		<section class="mt-6">
			<h3 class="text-content text-sm font-semibold">App usage</h3>
			{#if report.apps_usage.length > 0}
				<div class="mt-2 overflow-x-auto">
					<table class="w-full text-left text-sm">
						<thead>
							<tr class="text-content-muted">
								<th>App</th><th>Method</th><th>Time</th><th>Uses</th>
							</tr>
						</thead>
						<tbody>
							{#each report.apps_usage as app (`${app.method}:${app.slug}`)}
								<tr class="border-line border-t">
									<td class="py-2">{app.display_name}</td>
									<td class="py-2">{app.method}</td>
									<td class="font-code py-2">{formatObservedSeconds(app.seconds)}</td>
									<td class="font-code py-2">{app.times_used}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{:else}
				<p class="text-content-muted mt-2 text-sm">No closed app sessions were recorded.</p>
			{/if}
		</section>

		<section class="mt-6">
			<h3 class="text-content text-sm font-semibold">Parameter usage</h3>
			{#if report.parameters_usage.length > 0}
				<div class="mt-2 space-y-3">
					{#each report.parameters_usage as parameter (`${parameter.name}:${parameter.display_name}`)}
						<div class="border-line rounded-md border p-3">
							<p class="text-content text-sm font-medium">{parameter.display_name}</p>
							<p class="text-content-muted mt-1 text-xs">{parameter.description}</p>
							<ul class="mt-2 text-sm">
								{#each parameter.values as value (`${parameter.name}:${value.value}`)}
									<li class="flex justify-between gap-4 py-1">
										<span>{value.value}</span><span class="font-code">{value.count} builds</span>
									</li>
								{/each}
							</ul>
						</div>
					{/each}
				</div>
			{:else}
				<p class="text-content-muted mt-2 text-sm">
					No non-sensitive parameter usage was recorded.
				</p>
			{/if}
		</section>
	{/if}

	<section class="mt-6">
		<h3 class="text-content text-sm font-semibold">Connection latency</h3>
		{#if latencyNotice}
			<p class="text-content-muted mt-1 text-xs" data-notice="true">{latencyNotice}</p>
		{/if}
		{#if latencyUsers.length > 0}
			<div class="mt-2 overflow-x-auto">
				<table class="w-full text-left text-sm">
					<thead><tr class="text-content-muted"><th>User</th><th>P50</th><th>P95</th></tr></thead>
					<tbody>
						{#each latencyUsers as user, index (insightsUserKey(user, index))}
							<tr class="border-line border-t">
								<td class="py-2">{insightsUserLabel(user)}</td>
								<td class="font-code py-2">{user.latency_ms.p50.toFixed(1)} ms</td>
								<td class="font-code py-2">{user.latency_ms.p95.toFixed(1)} ms</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{:else}
			<p class="text-content-muted mt-2 text-sm">
				No latency samples were recorded for this template.
			</p>
		{/if}
	</section>

	<div class="mt-6">
		<InsightsReportPanel
			title="User activity"
			pending={activity.isPending}
			error={activity.error}
			hasData={Boolean(activity.data)}
			empty={!hasUserActivityData(activity.data)}
			permissionDescription="Template/read access is required for this template's activity."
			loadingText="Loading user activity…"
			emptyTitle="No user activity for this template"
			emptyDescription="No recorded sessions were returned for this template in the last 30 days."
			notice={activityNotice}
			onRetry={() => void refresh()}
		>
			<div class="overflow-x-auto">
				<table class="w-full text-left text-sm">
					<caption class="sr-only">User activity for this template</caption>
					<thead>
						<tr class="text-content-muted"><th>User</th><th>Observed time</th><th>Templates</th></tr>
					</thead>
					<tbody>
						{#each activityUsers as user, index (insightsUserKey(user, index))}
							<tr class="border-line border-t">
								<td class="py-2">
									<span class="block">{insightsUserLabel(user)}</span>
									{#if user.user_id}
										<span class="text-content-muted font-code block text-xs">{user.user_id}</span>
									{:else}
										<span class="text-content-muted block text-xs">{UNKNOWN_INSIGHTS_USER_NOTE}</span>
									{/if}
								</td>
								<td class="font-code py-2">{formatObservedSeconds(user.seconds)}</td>
								<td class="font-code py-2">{user.template_ids.length}</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		</InsightsReportPanel>
	</div>
{/if}
