<script lang="ts">
	import { page } from '$app/stores';
	import { templateByNameQueryOptions } from '$lib/api/queries/templates';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { reactiveQuery } from '$lib/query.svelte';

	const name = $derived($page.params.name ?? '');
	const template = reactiveQuery(() => templateByNameQueryOptions(name));
</script>

<h2 class="text-content text-base font-semibold">Insights</h2>
<p class="text-content-muted mt-1 text-sm">Usage, active users, and latency for this template.</p>

{#if $template.data}
	{#if $template.isError}
		<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {$template.error?.message ?? 'Could not refresh the template.'}
		</p>
	{/if}
	<div class="mt-5">
		<EmptyState
			title="Template insights unavailable"
			description="A template-insights query factory is required for DAU and latency series. The general usage summary is not a substitute, and no polling has been started."
		/>
	</div>
{:else if $template.isPending}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading template insights…</p>
{:else if $template.isError}
	<div class="mt-5">
		<EmptyState
			title="Insights unavailable"
			description={$template.error?.message ?? 'Could not load this template.'}
		/>
	</div>
{:else}
	<div class="mt-5">
		<EmptyState title="Insights unavailable" description="No template matched this name." />
	</div>
{/if}
