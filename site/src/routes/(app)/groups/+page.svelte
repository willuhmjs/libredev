<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { createQuery } from '@tanstack/svelte-query';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import { groupsQueryOptions, quotasQueryOptions } from '$lib/api/queries/directories';
	import type { User } from '$lib/api/types.gen';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { useOrganizationContext } from '$lib/organization-context.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { withGroupOrganization } from '$lib/group-admin';

	// Organization-aware lookups: the persisted switcher selection (and any
	// `?organization=` deep link) replaces the old `organization_ids[0]`.
	const context = useOrganizationContext($page.data.me as User | null | undefined);
	const orgId = $derived(context.organizationId);
	const groups = reactiveQuery(() => groupsQueryOptions(orgId));
	const quotas = reactiveQuery(() => quotasQueryOptions(orgId));
	const createPermission = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'create', resource: 'group' })
	);
	const createDisabled = $derived(createPermission.data?.allowed === false);
	const groupItems = $derived(groups.data ?? []);
	const quotaItems = $derived(quotas.data ?? []);

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<div class="mb-6 flex items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Groups</h1>
		<p class="text-content-muted text-sm">
			Directory groups and their workspace quotas in
			<strong class="text-content font-medium">{context.label || 'your organization'}</strong>.
		</p>
	</div>
	<Button
		variant="secondary"
		disabled={createDisabled}
		title={createDisabled ? 'Your role does not allow creating groups.' : undefined}
		onclick={() => {
			// eslint-disable-next-line svelte/no-navigation-without-resolve -- resolved path with organization identity appended
			void goto(withGroupOrganization(resolve('/(app)/groups/new'), orgId));
		}}
	>
		Create group
	</Button>
</div>

<div class="grid gap-6 lg:grid-cols-3">
	<div class="lg:col-span-2">
		<QueryState
			pending={Boolean(orgId) && groups.isPending}
			error={groups.error}
			hasData={Boolean(groups.data)}
			empty={!orgId || groupItems.length === 0}
			loadingText="Loading groups…"
			errorTitle="Groups unavailable"
			emptyTitle={orgId ? 'No groups' : 'No organization available'}
			emptyDescription={orgId
				? 'Groups sync from your identity provider or are created by organization admins.'
				: 'The signed-in user has no organization to query.'}
		>
			<Table>
				<caption class="sr-only">Directory groups</caption>
				<thead>
					<tr>
						<th class={thClass}>Group</th>
						<th class={thClass}>Members</th>
						<th class={thClass}>Credit allowance/day</th>
					</tr>
				</thead>
				<tbody>
					{#each groupItems as group (group.id)}
						<tr>
							<td class={`${tdClass} font-medium`}>{group.display_name || group.name}</td>
							<td class={tdClass}>{group.members_count}</td>
							<td class={tdClass}>
								{group.quota_allowance_credits === null
									? 'Not configured'
									: `${group.quota_allowance_credits} credits/day`}
							</td>
						</tr>
					{/each}
				</tbody>
			</Table>
		</QueryState>
	</div>

	<Card class="h-fit p-5">
		<h2 class="text-content text-sm font-semibold">Quota policies</h2>
		<p class="text-content-muted mt-1 text-xs">
			Latest-build consumed / allowance in generic credits/day.
		</p>
		<div class="mt-3">
			<QueryState
				pending={Boolean(orgId) && quotas.isPending}
				error={quotas.error}
				hasData={Boolean(quotas.data)}
				empty={!orgId || quotaItems.length === 0}
				loadingText="Loading quotas…"
				errorTitle="Quotas unavailable"
				emptyTitle={orgId ? 'No quota policies configured' : 'No organization available'}
				emptyDescription={orgId ? undefined : 'The signed-in user has no organization to query.'}
			>
				<dl class="space-y-3 text-sm">
					{#each quotaItems as policy (policy.owner_id)}
						<div>
							<dt class="text-content-muted font-code truncate text-xs">
								Owner {policy.owner_id}
							</dt>
							<dd class="font-code text-content text-xs">
								{policy.consumed_credits} / {policy.allowance_credits} credits/day
							</dd>
						</div>
					{/each}
				</dl>
			</QueryState>
		</div>
	</Card>
</div>
