<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { insightsQueryOptions } from '$lib/api/queries/directories';

	const insights = createQuery(() => insightsQueryOptions());
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">Monitoring</h1>
	<p class="text-content-muted text-sm">Deployment insights from usage rollups.</p>
</div>

<div class="grid gap-6 md:grid-cols-3">
	<Card class="p-5">
		<h2 class="text-content text-sm font-semibold">Active users</h2>
		<p class="font-code mt-2 text-2xl">{insights.data?.active_user_count ?? '—'}</p>
	</Card>
	<Card class="p-5">
		<h2 class="text-content text-sm font-semibold">Workspaces</h2>
		<p class="font-code mt-2 text-2xl">{insights.data?.workspace_count ?? '—'}</p>
	</Card>
	<Card class="p-5">
		<h2 class="text-content text-sm font-semibold">Period</h2>
		<p class="font-code text-content-muted mt-2 text-xs">
			{insights.data?.period_start ?? '—'} → {insights.data?.period_end ?? '—'}
		</p>
	</Card>
</div>

<div class="mt-6">
	<EmptyState
		title="Charts land with the metrics pipeline"
		description="Daily active users, activity heatmaps, and latency percentiles need the deployment metrics surface; the connection log is queryable through the audit view."
	/>
</div>
