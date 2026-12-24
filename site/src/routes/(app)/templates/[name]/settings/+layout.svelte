<script lang="ts">
	import type { Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import type { User } from '$lib/api/types.gen';
	import { useTemplateIdentity } from '$lib/template-identity.svelte';
	import { cn } from '$lib/utils';

	let { children }: { children: Snippet } = $props();

	// Every settings-section link re-carries the organization (and any
	// pinned template id) so switching sections cannot retarget another
	// organization's same-named template.
	const identity = useTemplateIdentity($page.data.me as User | null | undefined);
	const name = $derived(identity.name);
	const current = $derived($page.url.pathname);
	const sections = $derived([
		{ label: 'General', path: resolve('/(app)/templates/[name]/settings', { name }) },
		{
			label: 'Variables',
			path: resolve('/(app)/templates/[name]/settings/variables', { name }),
		},
		{
			label: 'Prebuilds',
			path: resolve('/(app)/templates/[name]/settings/prebuilds', { name }),
		},
		{
			label: 'Permissions',
			path: resolve('/(app)/templates/[name]/settings/permissions', { name }),
		},
	]);
</script>

<div class="flex flex-col gap-8 md:flex-row">
	<nav class="shrink-0 md:w-44" aria-label="Template settings">
		<ul class="flex gap-1 overflow-x-auto md:flex-col">
			{#each sections as section (section.path)}
				{@const active = current === section.path}
				<li>
					<a
						href={identity.withIdentity(section.path)}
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
