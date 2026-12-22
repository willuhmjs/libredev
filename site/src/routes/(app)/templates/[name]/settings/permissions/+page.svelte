<script lang="ts">
	import { page } from '$app/stores';
	import { templateByNameQueryOptions } from '$lib/api/queries/templates';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { reactiveQuery } from '$lib/query.svelte';

	const name = $derived($page.params.name ?? '');
	const template = reactiveQuery(() => templateByNameQueryOptions(name));
</script>

<h2 class="text-content text-base font-semibold">Permissions</h2>
<p class="text-content-muted mt-1 text-sm">User and group access for {name}.</p>

{#if $template.data}
	{#if $template.isError}
		<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {$template.error?.message ?? 'Could not refresh the template.'}
		</p>
	{/if}
	<div class="mt-5">
		<EmptyState
			title="Template permissions unavailable"
			description="A template-ACL query factory is required to list access grants. No permissions have been changed."
		/>
	</div>
{:else if $template.isPending}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading permissions…</p>
{:else if $template.isError}
	<div class="mt-5">
		<EmptyState
			title="Permissions unavailable"
			description={$template.error?.message ?? 'Could not load this template.'}
		/>
	</div>
{:else}
	<div class="mt-5">
		<EmptyState title="Template not found" description="No template matched this name." />
	</div>
{/if}
