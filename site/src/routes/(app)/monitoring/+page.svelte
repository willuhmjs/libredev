<script lang="ts">
	import { resolve } from '$app/paths';
	import { useQueryClient } from '@tanstack/svelte-query';
	import Button from '$lib/components/ui/button.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import InsightsReportPanel from '$lib/components/insights-report-panel.svelte';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import {
		dausQueryOptions,
		invalidateInsightsQueries,
		templateReportQueryOptions,
		usageInsightsQueryOptions,
		userActivityQueryOptions,
		userLatencyQueryOptions,
		userStatusCountsQueryOptions,
	} from '$lib/api/queries/insights';
	import type { InsightsWindow } from '$lib/api/insights';
	import { reactiveQuery } from '$lib/query.svelte';
	import {
		DEFAULT_INSIGHTS_DAYS,
		formatLatencyMs,
		hasDauData,
		hasLatencyData,
		hasStatusCountData,
		hasTemplateInsightsData,
		hasUnknownInsightsUsers,
		hasUsageData,
		hasUserActivityData,
		insightsUserKey,
		insightsUserLabel,
		makeInsightsWindow,
		parseInsightsWindow,
		parseTemplateIds,
		statusCountRows,
		UNKNOWN_INSIGHTS_USER_NOTE,
		UNKNOWN_INSIGHTS_VISIBILITY_NOTE,
		withInsightsFilters,
	} from '$lib/insights-dashboard';
	import { formatObservedSeconds } from '$lib/template-insights';

	const queryClient = useQueryClient();
	const deploymentPermission = reactiveQuery(() =>
		authorizationCheckQueryOptions({ action: 'read', resource: 'deployment_config' })
	);
	const userPermission = reactiveQuery(() =>
		authorizationCheckQueryOptions({ action: 'read', resource: 'user' })
	);

	const initialEnd = new Date();
	const initialWindow = makeInsightsWindow(DEFAULT_INSIGHTS_DAYS, initialEnd);
	const dateValue = (value: string): string => value.slice(0, 10);
	let startDate = $state(dateValue(initialWindow.startTime));
	let endDate = $state(dateValue(initialWindow.endTime));
	let organizationDraft = $state('');
	let templateDraft = $state('');
	let filterError = $state('');
	let filters = $state<{ window: InsightsWindow }>({ window: initialWindow });
	const reportWindow = $derived(filters.window);
	// DAU, status, and usage do not accept a template filter. Keep that filter
	// out of their keys and requests while retaining organization scoping.
	const deploymentWindow = $derived({
		startTime: reportWindow.startTime,
		endTime: reportWindow.endTime,
		...(reportWindow.organizationId ? { organizationId: reportWindow.organizationId } : {}),
	});
	const statusOrganizationScoped = $derived(Boolean(deploymentWindow.organizationId));

	const usage = reactiveQuery(() =>
		usageInsightsQueryOptions(deploymentWindow, deploymentPermission.data?.allowed === true)
	);
	const daus = reactiveQuery(() =>
		dausQueryOptions(
			{ ...deploymentWindow, tzOffset: 0 },
			deploymentPermission.data?.allowed === true
		)
	);
	const activity = reactiveQuery(() => userActivityQueryOptions(reportWindow));
	const latency = reactiveQuery(() => userLatencyQueryOptions(reportWindow));
	const templates = reactiveQuery(() => templateReportQueryOptions(reportWindow));
	const statuses = reactiveQuery(() =>
		userStatusCountsQueryOptions(
			{ ...deploymentWindow, timezone: 'UTC' },
			userPermission.data?.allowed === true || statusOrganizationScoped
		)
	);

	const refreshing = $derived(
		usage.isFetching ||
			daus.isFetching ||
			activity.isFetching ||
			latency.isFetching ||
			templates.isFetching ||
			statuses.isFetching
	);
	const activityUsers = $derived(activity.data?.report.users ?? []);
	const latencyUsers = $derived(latency.data?.report.users ?? []);
	// Per-user reports may include unknown end-user rows (0054). The tables
	// label those honestly and the panels disclose their auditor-only scope.
	const activityNotice = $derived(
		hasUnknownInsightsUsers(activityUsers) ? UNKNOWN_INSIGHTS_VISIBILITY_NOTE : undefined
	);
	const latencyNotice = $derived(
		hasUnknownInsightsUsers(latencyUsers) ? UNKNOWN_INSIGHTS_VISIBILITY_NOTE : undefined
	);
	const templateReport = $derived(templates.data?.report);
	const templateIntervals = $derived(templates.data?.interval_reports ?? []);
	const statusRows = $derived(statusCountRows(statuses.data));

	async function refresh(): Promise<void> {
		await invalidateInsightsQueries(queryClient);
	}

	function applyFilters(event: SubmitEvent): void {
		event.preventDefault();
		const parsed = parseInsightsWindow(startDate, endDate);
		if (!parsed) {
			filterError = 'Enter a valid UTC date range of no more than 365 days.';
			return;
		}
		filterError = '';
		filters = {
			window: withInsightsFilters(parsed, {
				organizationId: organizationDraft,
				templateIds: parseTemplateIds(templateDraft),
			}),
		};
	}

	function resetFilters(): void {
		const end = new Date();
		const next = makeInsightsWindow(DEFAULT_INSIGHTS_DAYS, end);
		startDate = dateValue(next.startTime);
		endDate = dateValue(next.endTime);
		organizationDraft = '';
		templateDraft = '';
		filterError = '';
		filters = { window: next };
	}
</script>

<div class="mb-6 flex flex-wrap items-start justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Monitoring</h1>
		<p class="text-content-muted text-sm">Recorded deployment insights from the existing usage rollups.</p>
	</div>
	<Button variant="outline" loading={refreshing} onclick={() => void refresh()}>Refresh reports</Button>
</div>

<form class="border-line bg-surface mb-6 rounded-lg border p-4" onsubmit={applyFilters}>
	<div class="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
		<div>
			<label class="text-content-muted mb-1 block text-xs" for="insights-start">Start date (UTC)</label>
			<Input id="insights-start" name="start" type="date" bind:value={startDate} required />
		</div>
		<div>
			<label class="text-content-muted mb-1 block text-xs" for="insights-end">End date (UTC)</label>
			<Input id="insights-end" name="end" type="date" bind:value={endDate} required />
		</div>
		<div>
			<label class="text-content-muted mb-1 block text-xs" for="insights-organization">
				Organization ID (optional)
			</label>
			<Input
				id="insights-organization"
				name="organization"
				bind:value={organizationDraft}
				autocomplete="off"
				placeholder="organization UUID"
			/>
		</div>
		<div>
			<label class="text-content-muted mb-1 block text-xs" for="insights-templates">
				Template IDs (comma-separated)
			</label>
			<Input
				id="insights-templates"
				name="templates"
				bind:value={templateDraft}
				autocomplete="off"
				placeholder="template UUIDs"
			/>
		</div>
	</div>
	<div class="mt-3 flex flex-wrap items-center gap-2">
		<Button type="submit" variant="secondary">Apply filters</Button>
		<Button variant="ghost" onclick={resetFilters}>Reset</Button>
		<span class="text-content-muted text-xs">Days are grouped in UTC; template reports are scoped by your read access.</span>
	</div>
	{#if filterError}
		<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{filterError}</p>
	{/if}
</form>

<div class="grid gap-4 xl:grid-cols-2">
	<InsightsReportPanel
		title="Deployment usage"
		pending={usage.isPending}
		error={usage.error}
		hasData={Boolean(usage.data)}
		empty={!hasUsageData(usage.data)}
		permissionPending={deploymentPermission.isPending}
		permissionError={deploymentPermission.error}
		permissionDenied={deploymentPermission.data?.allowed === false}
		permissionDescription="Deployment usage requires deployment_config/read."
		loadingText="Loading deployment usage…"
		emptyTitle="No deployment usage in this window"
		emptyDescription="The usage rollup returned no active users or live workspaces for this scope."
		onRetry={() => void refresh()}
	>
		<div class="grid gap-4 sm:grid-cols-3">
			<div>
				<p class="text-content-muted text-xs">Active users</p>
				<p class="font-code mt-1 text-2xl">{usage.data?.active_user_count ?? '—'}</p>
			</div>
			<div>
				<p class="text-content-muted text-xs">Workspaces</p>
				<p class="font-code mt-1 text-2xl">{usage.data?.workspace_count ?? '—'}</p>
			</div>
			<div class="sm:col-span-3">
				<p class="text-content-muted text-xs">Reported period</p>
				<p class="font-code mt-1 text-xs">
					<time datetime={usage.data?.period_start ?? ''}>{usage.data?.period_start ?? '—'}</time>
					→
					<time datetime={usage.data?.period_end ?? ''}>{usage.data?.period_end ?? '—'}</time>
				</p>
			</div>
		</div>
	</InsightsReportPanel>

	<InsightsReportPanel
		title="Daily active users"
		pending={daus.isPending}
		error={daus.error}
		hasData={Boolean(daus.data)}
		empty={!hasDauData(daus.data)}
		permissionPending={deploymentPermission.isPending}
		permissionError={deploymentPermission.error}
		permissionDenied={deploymentPermission.data?.allowed === false}
		permissionDescription="Daily active users require deployment_config/read."
		loadingText="Loading daily active users…"
		emptyTitle="No daily active users in this window"
		emptyDescription="No recorded workspace activity was found for the selected UTC days."
		onRetry={() => void refresh()}
	>
		<div class="overflow-x-auto">
			<table class="w-full text-left text-sm">
				<caption class="sr-only">Daily active users</caption>
				<thead><tr class="text-content-muted"><th>Day</th><th>Active users</th></tr></thead>
				<tbody>
					{#each daus.data?.entries ?? [] as entry (entry.date)}
						<tr class="border-line border-t">
							<td class="py-2"><time datetime={entry.date}>{entry.date}</time></td>
							<td class="font-code py-2">{entry.amount}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</InsightsReportPanel>

	<InsightsReportPanel
		title="User activity"
		pending={activity.isPending}
		error={activity.error}
		hasData={Boolean(activity.data)}
		empty={!hasUserActivityData(activity.data)}
		permissionDescription="Template/read access is required for the templates included in this report."
		loadingText="Loading user activity…"
		emptyTitle="No user activity in this window"
		emptyDescription="No recorded sessions were returned for the templates you can read."
		notice={activityNotice}
		onRetry={() => void refresh()}
	>
		<div class="overflow-x-auto">
			<table class="w-full text-left text-sm">
				<caption class="sr-only">User activity</caption>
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

	<InsightsReportPanel
		title="Connection latency"
		pending={latency.isPending}
		error={latency.error}
		hasData={Boolean(latency.data)}
		empty={!hasLatencyData(latency.data)}
		permissionDescription="Template/read access is required for the templates included in this report."
		loadingText="Loading connection latency…"
		emptyTitle="No latency samples in this window"
		emptyDescription="No recorded agent latency samples were returned for this scope."
		notice={latencyNotice}
		onRetry={() => void refresh()}
	>
		<div class="overflow-x-auto">
			<table class="w-full text-left text-sm">
				<caption class="sr-only">Connection latency percentiles</caption>
				<thead><tr class="text-content-muted"><th>User</th><th>P50</th><th>P95</th></tr></thead>
				<tbody>
					{#each latencyUsers as user, index (insightsUserKey(user, index))}
						<tr class="border-line border-t">
							<td class="py-2">{insightsUserLabel(user)}</td>
							<td class="font-code py-2">{formatLatencyMs(user.latency_ms.p50)}</td>
							<td class="font-code py-2">{formatLatencyMs(user.latency_ms.p95)}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	</InsightsReportPanel>

	<InsightsReportPanel
		title="Template insights"
		pending={templates.isPending}
		error={templates.error}
		hasData={Boolean(templates.data)}
		empty={!hasTemplateInsightsData(templates.data)}
		permissionDescription="Template/read access is required for the templates included in this report."
		loadingText="Loading template insights…"
		emptyTitle="No template insights in this window"
		emptyDescription="No recorded usage, app, parameter, or active-user intervals were returned for this scope."
		onRetry={() => void refresh()}
	>
		{#if templateReport}
			<div class="grid gap-3 sm:grid-cols-3">
				<div><p class="text-content-muted text-xs">Active users</p><p class="font-code mt-1 text-xl">{templateReport.active_users}</p></div>
				<div><p class="text-content-muted text-xs">Observed time</p><p class="font-code mt-1 text-xl">{formatObservedSeconds(templateReport.usage_total_seconds)}</p></div>
				<div><p class="text-content-muted text-xs">Reported apps</p><p class="font-code mt-1 text-xl">{templateReport.apps_usage.length}</p></div>
			</div>
		{/if}

		{#if templateIntervals.length > 0}
			<div class="mt-4 overflow-x-auto">
				<h3 class="text-content text-xs font-semibold">Active users by interval</h3>
				<table class="mt-2 w-full text-left text-sm">
					<thead><tr class="text-content-muted"><th>Start</th><th>End</th><th>Active users</th></tr></thead>
					<tbody>
						{#each templateIntervals as interval (interval.start_time)}
							<tr class="border-line border-t"><td class="py-2">{interval.start_time}</td><td class="py-2">{interval.end_time}</td><td class="font-code py-2">{interval.active_users}</td></tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}

		{#if templateReport && templateReport.apps_usage.length > 0}
			<div class="mt-4 overflow-x-auto">
				<h3 class="text-content text-xs font-semibold">App usage</h3>
				<table class="mt-2 w-full text-left text-sm">
					<thead><tr class="text-content-muted"><th>App</th><th>Method</th><th>Time</th><th>Uses</th></tr></thead>
					<tbody>
						{#each templateReport.apps_usage as app (`${app.method}:${app.slug}`)}
							<tr class="border-line border-t"><td class="py-2">{app.display_name}</td><td class="py-2">{app.method}</td><td class="font-code py-2">{formatObservedSeconds(app.seconds)}</td><td class="font-code py-2">{app.times_used}</td></tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}

		{#if templateReport && templateReport.parameters_usage.length > 0}
			<div class="mt-4 space-y-2">
				<h3 class="text-content text-xs font-semibold">Parameter usage</h3>
				{#each templateReport.parameters_usage as parameter (`${parameter.template_ids.join(',')}:${parameter.name}`)}
					<div class="border-line rounded-md border p-3">
						<p class="text-content text-sm font-medium">{parameter.display_name}</p>
						{#if parameter.description}<p class="text-content-muted mt-1 text-xs">{parameter.description}</p>{/if}
						<ul class="mt-2 text-sm">
							{#each parameter.values as value (`${parameter.template_ids.join(',')}:${parameter.name}:${value.value}`)}
								<li class="flex justify-between gap-4 py-1"><span>{value.value}</span><span class="font-code">{value.count} builds</span></li>
							{/each}
						</ul>
					</div>
				{/each}
			</div>
		{/if}
	</InsightsReportPanel>

	<InsightsReportPanel
		title="User status counts"
		pending={statuses.isPending}
		error={statuses.error}
		hasData={Boolean(statuses.data)}
		empty={!hasStatusCountData(statuses.data)}
		permissionPending={userPermission.isPending && !statusOrganizationScoped}
		permissionError={statusOrganizationScoped ? undefined : userPermission.error}
		permissionDenied={userPermission.data?.allowed === false && !statusOrganizationScoped}
		permissionDescription="User status counts require user/read."
		loadingText="Loading user status counts…"
		emptyTitle="No user status counts in this window"
		emptyDescription="No active, suspended, or dormant user counts were recorded for the selected UTC days."
		onRetry={() => void refresh()}
	>
		<div class="overflow-x-auto">
			<table class="w-full text-left text-sm">
				<caption class="sr-only">User status counts</caption>
				<thead><tr class="text-content-muted"><th>Status</th><th>Day</th><th>Count</th></tr></thead>
				<tbody>
					{#each statusRows as row (`${row.status}:${row.date}`)}
						<tr class="border-line border-t"><td class="py-2">{row.status}</td><td class="py-2"><time datetime={row.date}>{row.date}</time></td><td class="font-code py-2">{row.count}</td></tr>
					{/each}
				</tbody>
			</table>
		</div>
	</InsightsReportPanel>
</div>

<div class="mt-6 grid gap-4 lg:grid-cols-2">
	<a
		class="border-line bg-surface hover:border-content-muted block rounded-md border p-5"
		href={resolve('/(app)/monitoring/connection-log')}
	>
		<h2 class="text-content text-sm font-semibold">Connection log</h2>
		<p class="text-content-muted mt-1 text-sm">
			SSH, terminal/IDE, workspace-app, port-forward, and tunnel sessions, filtered and paginated.
			Members see their own; auditors see their organization.
		</p>
	</a>
	<a
		class="border-line bg-surface hover:border-content-muted block rounded-md border p-5"
		href={resolve('/(app)/monitoring/fleet-builds')}
	>
		<h2 class="text-content text-sm font-semibold">Fleet build updates</h2>
		<p class="text-content-muted mt-1 text-sm">
			Deployment-wide build transitions streamed from the global build-update lane. Requires
			site-scope workspace read; ordinary members watch each workspace’s own event stream.
		</p>
	</a>
	<a
		class="border-line bg-surface hover:border-content-muted block rounded-md border p-5"
		href={resolve('/(app)/monitoring/coordinator')}
	>
		<h2 class="text-content text-sm font-semibold">Mesh coordinator</h2>
		<p class="text-content-muted mt-1 text-sm">
			Read-only live peers, connection state, sanitized endpoints, and authorized tunnel pairs.
			Requires deployment read permission.
		</p>
	</a>
</div>
