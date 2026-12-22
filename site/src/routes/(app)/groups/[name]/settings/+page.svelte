<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { meQueryOptions } from '$lib/api/queries/auth';
	import { groupsQueryOptions } from '$lib/api/queries/directories';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { reactiveQuery } from '$lib/query.svelte';

	const me = createQuery(meQueryOptions());
	const organizationId = $derived($me.data?.organization_ids[0]);
	const groups = reactiveQuery(() => groupsQueryOptions(organizationId));
	const name = $derived($page.params.name ?? '');
	const groupList = $derived($groups.data ?? []);
	const group = $derived(
		groupList.find((item) => item.name === name || item.display_name === name)
	);
</script>

{#if group}
	<div class="mb-6">
		<h1 class="text-content text-lg font-semibold">{group.display_name || group.name} settings</h1>
		<p class="text-content-muted text-sm">Group identity, membership, and quota controls</p>
	</div>
	{#if $groups.isError}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {$groups.error?.message ?? 'Could not refresh this group.'}
		</p>
	{/if}
	<Card class="p-5">
		<dl class="space-y-3 text-sm">
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Name</dt>
				<dd>{group.name}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Display name</dt>
				<dd>{group.display_name || 'Not provided'}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Organization id</dt>
				<dd class="font-code max-w-64 truncate text-xs">{group.organization_id}</dd>
			</div>
		</dl>
	</Card>
	<div class="mt-5">
		<EmptyState
			title="Group editing unavailable"
			description="Group update, membership, quota, and delete mutation factories are required. No settings have been changed."
		/>
	</div>
	<a
		class="text-action mt-5 inline-block text-sm hover:underline"
		href={resolve('/(app)/groups/[name]', { name: group.name })}>Back to group</a
	>
{:else if $me.isPending}
	<p class="text-content-muted text-sm" role="status">Loading account…</p>
{:else if $me.isError}
	<EmptyState
		title="Settings unavailable"
		description={$me.error?.message ?? 'Could not load the current account.'}
	/>
{:else if !organizationId}
	<EmptyState
		title="No organization"
		description="Your account does not report an organization for group lookup."
	/>
{:else if $groups.isPending}
	<p class="text-content-muted text-sm" role="status">Loading group settings…</p>
{:else if $groups.isError}
	<EmptyState
		title="Settings unavailable"
		description={$groups.error?.message ?? 'Could not load groups.'}
	/>
{:else if groupList.length === 0}
	<EmptyState title="No groups" description="This organization has no groups." />
{:else}
	<EmptyState
		title="Group not in loaded results"
		description="No group matched this name in the loaded directory page. A group-detail query factory is required to check other pages."
	/>
{/if}
