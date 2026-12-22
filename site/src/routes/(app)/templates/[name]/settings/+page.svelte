<script lang="ts">
	import { page } from '$app/stores';
	import { templateByNameQueryOptions } from '$lib/api/queries/templates';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { reactiveQuery } from '$lib/query.svelte';

	const name = $derived($page.params.name ?? '');
	const template = reactiveQuery(() => templateByNameQueryOptions(name));
</script>

{#if $template.data}
	{@const tpl = $template.data}
	<h2 class="text-content text-base font-semibold">General</h2>
	<p class="text-content-muted mt-1 text-sm">Template identity and defaults.</p>
	{#if $template.isError}
		<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {$template.error?.message ?? 'Could not refresh the template.'}
		</p>
	{/if}
	<Card class="mt-5 p-5">
		<dl class="space-y-3 text-sm">
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Name</dt>
				<dd>{tpl.name}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Display name</dt>
				<dd>{tpl.display_name || 'Not provided'}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Description</dt>
				<dd>{tpl.description || 'Not provided'}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Active version id</dt>
				<dd class="font-code max-w-64 truncate text-xs">{tpl.active_version_id || 'None'}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Provisioner</dt>
				<dd>{tpl.provisioner}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Updated</dt>
				<dd>{tpl.updated_at}</dd>
			</div>
		</dl>
	</Card>
	<div class="mt-5">
		<EmptyState
			title="Template editing unavailable"
			description="A template-update mutation factory is required. These values have not been changed."
		/>
	</div>
{:else if $template.isPending}
	<p class="text-content-muted text-sm" role="status">Loading template settings…</p>
{:else if $template.isError}
	<EmptyState
		title="Settings unavailable"
		description={$template.error?.message ?? 'Could not load this template.'}
	/>
{:else}
	<EmptyState title="Template not found" description="No template matched this name." />
{/if}
