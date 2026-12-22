<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { meQueryOptions } from '$lib/api/queries/auth';
	import { groupsQueryOptions } from '$lib/api/queries/directories';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { formatDurationMs } from '$lib/status';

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
	<div class="mb-6 flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-content text-lg font-semibold">{group.display_name || group.name}</h1>
			<p class="text-content-muted text-sm">Group details and membership</p>
		</div>
		<a
			class="text-action text-sm hover:underline"
			href={resolve('/(app)/groups/[name]/settings', { name: group.name })}>Group settings</a
		>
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
				<dt class="text-content-muted">Members</dt>
				<dd>{group.members_count}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Quota allowance</dt>
				<dd>{formatDurationMs(group.quota_allowance_ms) ?? 'None'}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Group id</dt>
				<dd class="font-code max-w-64 truncate text-xs">{group.id}</dd>
			</div>
		</dl>
	</Card>
	<div class="mt-5">
		<EmptyState
			title="Members unavailable"
			description="A group-members query factory is required. Membership has not been changed."
		/>
	</div>
{:else if $me.isPending}
	<p class="text-content-muted text-sm" role="status">Loading account…</p>
{:else if $me.isError}
	<EmptyState
		title="Group unavailable"
		description={$me.error?.message ?? 'Could not load the current account.'}
	/>
{:else if !organizationId}
	<EmptyState
		title="No organization"
		description="Your account does not report an organization for group lookup."
	/>
{:else if $groups.isPending}
	<p class="text-content-muted text-sm" role="status">Loading group…</p>
{:else if $groups.isError}
	<EmptyState
		title="Group unavailable"
		description={$groups.error?.message ?? 'Could not load groups.'}
	/>
{:else if groupList.length === 0}
	<EmptyState title="No groups" description="This organization has no groups." />
{:else}
	<EmptyState
		title="Group not in loaded results"
		description="No group in this organization matched this name. It may have been deleted, or your account may not have read access to it."
	/>
{/if}
