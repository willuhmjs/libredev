<script lang="ts">
	import type { Snippet } from 'svelte';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { cn } from '$lib/utils';

	let { children }: { children: Snippet } = $props();

	const SECTIONS = [
		{ label: 'Account', href: '/@me/settings' },
		{ label: 'Security', href: '/@me/settings/security' },
		{ label: 'Tokens', href: '/@me/settings/tokens' },
		{ label: 'Applications', href: '/@me/settings/applications' },
		{ label: 'Secrets', href: '/@me/settings/secrets' },
		{ label: 'Git connections', href: '/@me/settings/external-auth' },
		{ label: 'SSH keys', href: '/@me/settings/ssh-keys' },
		{ label: 'Dotfiles', href: '/@me/settings/dotfiles' },
		{ label: 'Appearance', href: '/@me/settings/appearance' },
		{ label: 'Schedule', href: '/@me/settings/schedule' },
		{ label: 'Notifications', href: '/@me/settings/notifications' },
	] as const;

	const current = $derived($page.url.pathname);
</script>

<div class="flex flex-col gap-8 md:flex-row">
	<nav class="shrink-0 md:w-44" aria-label="Settings">
		<ul class="flex gap-1 overflow-x-auto md:flex-col">
			{#each SECTIONS as section (section.href)}
				<li>
					<a
						href={resolve(section.href)}
						class={cn(
							'block rounded-md px-3 py-1.5 text-sm whitespace-nowrap transition-colors',
							current === section.href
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
