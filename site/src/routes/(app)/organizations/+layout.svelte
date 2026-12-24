<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { createQuery } from '@tanstack/svelte-query';
	import type { Snippet } from 'svelte';
	import type { User } from '$lib/api/types.gen';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import Button from '$lib/components/ui/button.svelte';
	import { useOrganizationContext } from '$lib/organization-context.svelte';
	import { cn } from '$lib/utils';

	let { children }: { children: Snippet } = $props();

	const context = useOrganizationContext($page.data.me as User | null | undefined);

	// Settings visibility is a hint; the update route stays the authority.
	const canEditSettings = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'update', resource: 'organization' })
	);
	const canCreate = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'create', resource: 'organization' })
	);

	const tabs = $derived([
		{
			label: 'Members',
			href: '/(app)/organizations' as const,
			active: $page.url.pathname === '/organizations',
		},
		{
			label: 'Roles',
			href: '/(app)/organizations/roles' as const,
			active: $page.url.pathname.startsWith('/organizations/roles'),
		},
		{
			label: 'OAuth apps',
			href: '/(app)/organizations/oauth2' as const,
			active: $page.url.pathname.startsWith('/organizations/oauth2'),
		},
		...(canEditSettings.data?.allowed === false
			? []
			: [
					{
						label: 'Settings',
						href: '/(app)/organizations/settings' as const,
						active: $page.url.pathname === '/organizations/settings',
					},
					{
						label: 'Workspace sharing',
						href: '/(app)/organizations/settings/sharing' as const,
						active: $page.url.pathname.startsWith('/organizations/settings/sharing'),
					},
				]),
	]);
</script>

<div class="mb-6 flex flex-wrap items-end justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">
			Organization
			{#if context.label}
				<span class="text-content" aria-label="Current organization">· {context.label}</span>
			{/if}
		</h1>
		<p class="text-content-muted text-sm">
			Membership and settings for the selected organization. Switch organizations from the sidebar.
		</p>
	</div>
	{#if canCreate.data?.allowed === true}
		<a href={resolve('/(app)/organizations/new')}>
			<Button variant="secondary" size="sm">New organization</Button>
		</a>
	{/if}
</div>

{#if context.organizationId}
	<nav aria-label="Organization sections" class="border-line mb-5 flex gap-1 border-b">
		{#each tabs as tab (tab.href)}
			<a
				href={resolve(tab.href)}
				aria-current={tab.active ? 'page' : undefined}
				class={cn(
					'-mb-px border-b-2 px-3 py-2 text-sm transition-colors',
					tab.active
						? 'border-action text-content font-medium'
						: 'text-content-muted hover:text-content border-transparent'
				)}
			>
				{tab.label}
			</a>
		{/each}
	</nav>
{/if}

{@render children()}
