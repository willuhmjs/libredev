<script lang="ts">
	import type { Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { cn } from '$lib/utils';

	let { children }: { children: Snippet } = $props();

	const name = $derived($page.params.name ?? '');
	const current = $derived($page.url.pathname);
</script>

<div class="flex flex-col gap-8 md:flex-row">
	<nav class="shrink-0 md:w-44" aria-label="Template settings">
		<ul class="flex gap-1 overflow-x-auto md:flex-col">
			{#each [{ label: 'General', href: resolve( '/(app)/templates/[name]/settings', { name } ) }, { label: 'Variables', href: resolve( '/(app)/templates/[name]/settings/variables', { name } ) }, { label: 'Prebuilds', href: resolve( '/(app)/templates/[name]/settings/prebuilds', { name } ) }, { label: 'Permissions', href: resolve( '/(app)/templates/[name]/settings/permissions', { name } ) }] as section (section.href)}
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
