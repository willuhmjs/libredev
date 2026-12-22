<script lang="ts">
	import type { Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import type { User } from '$lib/api/types.gen';
	import { resolveOwner } from '$lib/guard';
	import { cn } from '$lib/utils';
	import { parseWorkspaceSegment } from '$lib/urls';

	let { children }: { children: Snippet } = $props();

	const me: User | null | undefined = $derived($page.data.me);
	const owner = $derived(resolveOwner($page.params.owner, me));
	const workspaceName = $derived(parseWorkspaceSegment($page.params.workspace ?? '').name);
	const current = $derived($page.url.pathname);
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">Workspace settings</h1>
	<p class="text-content-muted text-sm">@{owner}/{workspaceName}</p>
</div>

<div class="flex flex-col gap-8 md:flex-row">
	<nav class="shrink-0 md:w-44" aria-label="Workspace settings">
		<ul class="flex gap-1 overflow-x-auto md:flex-col">
			{#each [{ label: 'General', href: resolve( '/(app)/@[owner]/[workspace]/settings', { owner, workspace: workspaceName } ) }, { label: 'Parameters', href: resolve( '/(app)/@[owner]/[workspace]/settings/parameters', { owner, workspace: workspaceName } ) }, { label: 'Schedule', href: resolve( '/(app)/@[owner]/[workspace]/settings/schedule', { owner, workspace: workspaceName } ) }, { label: 'Sharing', href: resolve( '/(app)/@[owner]/[workspace]/settings/sharing', { owner, workspace: workspaceName } ) }] as section (section.href)}
				{@const active = current === section.href}
				<li>
					<a
						href={section.href}
						aria-current={active ? 'page' : undefined}
						class={cn(
							'block rounded-md px-3 py-1.5 text-sm whitespace-nowrap transition-colors',
							active
								? 'bg-action-subtle text-content font-medium'
								: 'text-content-muted hover:bg-surface hover:text-content'
						)}
					>
						{section.label}
					</a>
				</li>
			{/each}
		</ul>
	</nav>
	<div class="min-w-0 flex-1">
		{@render children()}
	</div>
</div>
