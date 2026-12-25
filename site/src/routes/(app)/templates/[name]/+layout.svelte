<script lang="ts">
	import type { Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import type { User } from '$lib/api/types.gen';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { useTemplateIdentity } from '$lib/template-identity.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { cn } from '$lib/utils';

	let { children }: { children: Snippet } = $props();

	const identity = useTemplateIdentity($page.data.me as User | null | undefined);
	const name = $derived(identity.name);
	const base = $derived(resolve('/(app)/templates/[name]', { name }));
	// Identity contract: the organization resolves the name, and every tab
	// link re-carries the organization (and any pinned template id) so no
	// navigation inside this lane can silently retarget another organization.
	const template = reactiveQuery(() => identity.byName());
	const current = $derived($page.url.pathname);
	const tabs = $derived([
		{ label: 'Overview', path: resolve('/(app)/templates/[name]', { name }) },
		{ label: 'Docs', path: resolve('/(app)/templates/[name]/docs', { name }) },
		{ label: 'Versions', path: resolve('/(app)/templates/[name]/versions', { name }) },
		{ label: 'Insights', path: resolve('/(app)/templates/[name]/insights', { name }) },
		{ label: 'Embed', path: resolve('/(app)/templates/[name]/embed', { name }) },
		{ label: 'Settings', path: resolve('/(app)/templates/[name]/settings', { name }) },
	]);
</script>

{#if template.data}
	{@const tpl = template.data}
	<div class="mb-6">
		<h1 class="text-content text-lg font-semibold">{tpl.display_name || tpl.name}</h1>
		<p class="text-content-muted text-sm">{tpl.description || 'No description provided.'}</p>
		<p class="text-content-faint mt-1 text-xs">
			Organization: <span data-testid="template-organization-label">{identity.label}</span>
			{#if tpl.id}
				· template id <span class="font-code">{tpl.id}</span>
			{/if}
		</p>
	</div>
	{#if template.isError}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {template.error?.message ?? 'Could not refresh the template.'}
		</p>
	{/if}
	<nav class="border-line mb-6 border-b" aria-label="Template sections">
		<ul class="flex gap-1 overflow-x-auto">
			{#each tabs as tab (tab.path)}
				{@const active =
					current === tab.path || (tab.path !== base && current.startsWith(`${tab.path}/`))}
				<li>
					<a
						href={identity.withIdentity(tab.path)}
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
{:else if identity.resolving}
	<p class="text-content-muted text-sm" role="status">Loading template…</p>
{:else if identity.missing}
	<EmptyState
		title="No organization selected"
		description="This template address needs an organization to resolve. Pick one in the organization switcher, or open the template from the templates list."
	>
		<a class="text-action text-sm hover:underline" href={resolve('/(app)/templates')}>
			Browse templates
		</a>
	</EmptyState>
{:else if template.isPending}
	<p class="text-content-muted text-sm" role="status">Loading template…</p>
{:else if template.isError}
	<EmptyState
		title="Template unavailable"
		description={template.error?.message ?? 'Could not load this template.'}
	/>
{:else}
	<EmptyState
		title="Template not found"
		description="No template with this name exists in the selected organization."
	/>
{/if}
