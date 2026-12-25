<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import type { User } from '$lib/api/types.gen';
	import { meQueryOptions } from '$lib/api/queries/auth';
	import { groupMembersQueryOptions, groupsQueryOptions } from '$lib/api/queries/directories';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { useOrganizationContext } from '$lib/organization-context.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import {
		groupMutationTarget,
		resolveGroupName,
		withGroupOrganization,
	} from '$lib/group-admin';

	const me = createQuery(() => meQueryOptions());
	const context = useOrganizationContext(me.data);
	const organizationId = $derived(context.organization?.id || context.organizationId || undefined);
	// A URL can carry an organization slug. Wait for the readable organization
	// row to canonicalize it before matching group organization_id values.
	const organizationResolving = $derived(context.organizations.isPending && !context.organization);
	const resolutionOrganizationId = $derived(organizationResolving ? '' : organizationId);
	const groups = reactiveQuery(() =>
		groupsQueryOptions(organizationResolving ? undefined : organizationId)
	);
	const name = $derived($page.params.name ?? '');
	const groupList = $derived(groups.data ?? []);
	// The route segment is a canonical name, never a display-name alias.
	// Filtering by organization as well as by name also protects against a
	// stale or accidentally unscoped list during an organization switch.
	const groupResolution = $derived(
		resolveGroupName(groupList, name, resolutionOrganizationId ?? '')
	);
	const group = $derived(groupMutationTarget(groupResolution));
	const members = reactiveQuery(() => groupMembersQueryOptions(group?.organization_id, group?.id));
	const memberRows = $derived(members.data ?? []);

	function userLabel(user: User): string {
		return user.username || user.name || user.email || user.id;
	}
</script>

{#if group}
	<div class="mb-6 flex flex-wrap items-center justify-between gap-4">
		<div class="flex items-center gap-3">
			{#if group.avatar_url}
				<img src={group.avatar_url} alt="" class="size-10 rounded-md object-cover" />
			{/if}
			<div>
				<h1 class="text-content text-lg font-semibold">{group.display_name || group.name}</h1>
				<p class="text-content-muted text-sm">Group details and membership</p>
			</div>
		</div>
		<a
			class="text-action text-sm hover:underline"
			href={withGroupOrganization(
				resolve('/(app)/groups/[name]/settings', { name: group.name }),
				group.organization_id
			)}
		>
			Group settings
		</a>
	</div>
	{#if groups.isError}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {groups.error?.message ?? 'Could not refresh this group.'}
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
				<dt class="text-content-muted">Members</dt>
				<dd>{group.members_count}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Credit allowance/day</dt>
				<dd>
					{group.quota_allowance_credits === null
						? 'Not configured'
						: `${group.quota_allowance_credits} credits/day`}
				</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Source</dt>
				<dd>{group.source}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Group id</dt>
				<dd class="font-code max-w-64 truncate text-xs" title={group.id}>{group.id}</dd>
			</div>
		</dl>
	</Card>

	<section class="mt-5" aria-labelledby="group-members-heading">
		<div class="mb-3 flex flex-wrap items-center justify-between gap-3">
			<div>
				<h2 id="group-members-heading" class="text-content text-sm font-semibold">Members</h2>
				<p class="text-content-muted text-xs">Live users in this group.</p>
			</div>
			<a
				class="text-action text-sm hover:underline"
				href={withGroupOrganization(
					resolve('/(app)/groups/[name]/settings', { name: group.name }),
					group.organization_id
				)}
			>
				Manage members
			</a>
		</div>
		<QueryState
			pending={members.isPending}
			error={members.error}
			hasData={Boolean(members.data)}
			empty={memberRows.length === 0}
			loadingText="Loading members…"
			errorTitle="Members unavailable"
			errorDescription="Your role may not allow reading this group's members."
			emptyTitle="No members"
			emptyDescription="This group has no members yet. Add members from Group settings."
		>
			<ul class="divide-line border-line divide-y rounded-md border">
				{#each memberRows as user (user.id)}
					<li class="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
						<div>
							<p class="text-content text-sm font-medium">{userLabel(user)}</p>
							{#if user.name || user.email}
								<p class="text-content-muted text-xs">{user.name || user.email}</p>
							{/if}
						</div>
						<span class="text-content-muted font-code text-xs">{user.id}</span>
					</li>
				{/each}
			</ul>
		</QueryState>
	</section>
{:else if me.isPending}
	<p class="text-content-muted text-sm" role="status">Loading account…</p>
{:else if me.isError}
	<div role="alert">
		<EmptyState
			title="Group unavailable"
			description={me.error?.message ?? 'Could not load the current account.'}
		/>
	</div>
{:else if organizationResolving}
	<p class="text-content-muted text-sm" role="status">Loading organization…</p>
{:else if !organizationId}
	<EmptyState
		title="No organization"
		description="Your account does not belong to an organization you can read, and no readable organization could be resolved for group lookup."
	/>
{:else if groups.isPending}
	<p class="text-content-muted text-sm" role="status">Loading group…</p>
{:else if groups.isError}
	<div role="alert">
		<EmptyState
			title="Group unavailable"
			description={groups.error?.message ?? 'Could not load groups.'}
		/>
	</div>
{:else if groupList.length === 0}
	<EmptyState
		title="No groups"
		description="The selected organization has no groups. Use the organization switcher to view another organization."
	/>
{:else if groupResolution.status === 'ambiguous'}
	<div role="alert">
		<EmptyState
			title="Ambiguous group name"
			description="More than one group in the selected organization has this canonical name. No group was selected, so settings and membership changes are unavailable."
		/>
	</div>
{:else}
	<div role="status">
		<EmptyState
			title="Group not found"
			description="No group with canonical name “{name}” exists in the selected organization. Display names are search labels, not route identifiers; it may have been deleted or live in another organization."
		/>
	</div>
{/if}
