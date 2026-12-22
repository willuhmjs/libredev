<script lang="ts">
	import type { Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { templateByNameQueryOptions } from '$lib/api/queries/templates';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { cn } from '$lib/utils';

	let { children }: { children: Snippet } = $props();

	const name = $derived($page.params.name ?? '');
	const base = $derived(resolve('/(app)/templates/[name]', { name }));
	const template = reactiveQuery(() => templateByNameQueryOptions(name));
	const current = $derived($page.url.pathname);
</script>

{#if $template.data}
	{@const tpl = $template.data}
	<div class="mb-6">
		<h1 class="text-content text-lg font-semibold">{tpl.display_name || tpl.name}</h1>
		<p class="text-content-muted text-sm">{tpl.description || 'No description provided.'}</p>
	</div>
	{#if $template.isError}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {$template.error?.message ?? 'Could not refresh the template.'}
		</p>
	{/if}
	<nav class="border-line mb-6 border-b" aria-label="Template sections">
		<ul class="flex gap-1 overflow-x-auto">
			{#each [{ label: 'Overview', href: resolve( '/(app)/templates/[name]', { name } ) }, { label: 'Versions', href: resolve( '/(app)/templates/[name]/versions', { name } ) }, { label: 'Insights', href: resolve( '/(app)/templates/[name]/insights', { name } ) }, { label: 'Settings', href: resolve( '/(app)/templates/[name]/settings', { name } ) }] as tab (tab.href)}
				{@const active =
					current === tab.href || (tab.href !== base && current.startsWith(`${tab.href}/`))}
				<li>
					<a
						href={tab.href}
						aria-current={active ? 'page' : undefined}
						class={cn(
							'block border-b-2 px-3 py-2 text-sm whitespace-nowrap',
							active
								? 'border-action text-content font-medium'
								: 'text-content-muted hover:text-content border-transparent'
						)}
					>
						{tab.label}
					</a>
				</li>
			{/each}
		</ul>
	</nav>
	{@render children()}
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
