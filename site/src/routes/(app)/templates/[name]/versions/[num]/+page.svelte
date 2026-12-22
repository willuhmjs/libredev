<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import {
		templateByNameQueryOptions,
		templateVersionsQueryOptions,
	} from '$lib/api/queries/templates';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { reactiveQuery } from '$lib/query.svelte';

	const name = $derived($page.params.name ?? '');
	const versionParam = $derived($page.params.num ?? '');
	const template = reactiveQuery(() => templateByNameQueryOptions(name));
	const versions = reactiveQuery(() => templateVersionsQueryOptions($template.data?.id));
	const versionList = $derived($versions.data ?? []);
	const version = $derived(
		versionList.find((item) => item.name === versionParam || item.id === versionParam)
	);
</script>

{#if $template.data}
	{#if version}
		<div class="mb-5 flex items-center justify-between gap-4">
			<div>
				<h2 class="text-content text-base font-semibold">{version.name || version.id}</h2>
				<p class="text-content-muted text-sm">Template version details</p>
			</div>
			<a
				class="text-action text-sm hover:underline"
				href={resolve('/(app)/templates/[name]/versions', { name })}>All versions</a
			>
		</div>
		{#if $versions.isError}
			<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
				Refresh failed: {$versions.error?.message ?? 'Could not refresh this version.'}
			</p>
		{/if}
		<Card class="p-5">
			<dl class="space-y-3 text-sm">
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Version</dt>
					<dd class="font-code text-xs">{version.name || version.id}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Status</dt>
					<dd class="ld-status--{version.job_status}">{version.job_status}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Created</dt>
					<dd>{version.created_at}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Message</dt>
					<dd>{version.message || 'No message provided.'}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Version id</dt>
					<dd class="font-code max-w-64 truncate text-xs">{version.id}</dd>
				</div>
			</dl>
		</Card>
		<div class="mt-5">
			<EmptyState
				title="Import logs are not served yet"
				description="The delivered log stream is per workspace build; the import job's logs have no read endpoint. Nothing is shown in its place."
			/>
		</div>
	{:else if $versions.isPending}
		<p class="text-content-muted text-sm" role="status">Loading version…</p>
	{:else if $versions.isError}
		<EmptyState
			title="Version unavailable"
			description={$versions.error?.message ?? 'Could not load this version.'}
		/>
	{:else}
		<EmptyState
			title="Version not found"
			description="No published version of this template matched this name or id. The delivered versions list is complete, so a missing entry means the version does not exist here."
		/>
	{/if}
{:else if $template.isPending}
	<p class="text-content-muted text-sm" role="status">Loading template…</p>
{:else if $template.isError}
	<EmptyState
		title="Template unavailable"
		description={$template.error?.message ?? 'Could not load this template.'}
	/>
{:else}
	<EmptyState title="Template not found" description="No template matched this name." />
{/if}
