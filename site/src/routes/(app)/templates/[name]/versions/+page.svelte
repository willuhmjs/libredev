<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import {
		templateByNameQueryOptions,
		templateVersionsQueryOptions,
	} from '$lib/api/queries/templates';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { reactiveQuery } from '$lib/query.svelte';

	const name = $derived($page.params.name ?? '');
	const template = reactiveQuery(() => templateByNameQueryOptions(name));
	const versions = reactiveQuery(() => templateVersionsQueryOptions($template.data?.id));
	const versionList = $derived($versions.data ?? []);
</script>

<h2 class="text-content text-base font-semibold">Versions</h2>
<p class="text-content-muted mt-1 text-sm">Published template versions and their import status.</p>

{#if $template.data}
	{#if versionList.length > 0}
		{#if $versions.isError}
			<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
				Refresh failed: {$versions.error?.message ?? 'Could not refresh versions.'}
			</p>
		{/if}
		<ul class="divide-line border-line bg-surface mt-5 divide-y rounded-lg border">
			{#each versionList as version (version.id)}
				<li class="flex flex-wrap items-center justify-between gap-3 p-4 text-sm">
					<a
						class="text-action font-medium hover:underline"
						href={resolve('/(app)/templates/[name]/versions/[num]', {
							name,
							num: version.name || version.id,
						})}
					>
						{version.name || version.id}
					</a>
					<span class="ld-status--{version.job_status}">{version.job_status}</span>
					<time class="font-code text-content-faint text-xs" datetime={version.created_at}
						>{version.created_at}</time
					>
				</li>
			{/each}
		</ul>
	{:else if $versions.isPending}
		<p class="text-content-muted mt-5 text-sm" role="status">Loading versions…</p>
	{:else if $versions.isError}
		<div class="mt-5">
			<EmptyState
				title="Versions unavailable"
				description={$versions.error?.message ?? 'Could not load template versions.'}
			/>
		</div>
	{:else}
		<div class="mt-5">
			<EmptyState title="No versions" description="This template has no published versions." />
		</div>
	{/if}
{:else if $template.isPending}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading template…</p>
{:else if $template.isError}
	<div class="mt-5">
		<EmptyState
			title="Template unavailable"
			description={$template.error?.message ?? 'Could not load this template.'}
		/>
	</div>
{:else}
	<div class="mt-5">
		<EmptyState title="Template not found" description="No template matched this name." />
	</div>
{/if}
