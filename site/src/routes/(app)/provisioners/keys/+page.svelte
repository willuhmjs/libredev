<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { provisionerKeysQueryOptions } from '$lib/api/queries/directories';
	import Button from '$lib/components/ui/button.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Table from '$lib/components/ui/table.svelte';

	const keys = createQuery(provisionerKeysQueryOptions());
	const keyList = $derived($keys.data ?? []);
	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<div class="mb-6 flex flex-wrap items-start justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Provisioner keys</h1>
		<p class="text-content-muted text-sm">Scoped credentials used by provisioners</p>
	</div>
	<Button variant="outline" loading={$keys.isFetching} onclick={() => void $keys.refetch()}
		>Refresh</Button
	>
</div>

{#if keyList.length > 0}
	{#if $keys.isError}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {$keys.error?.message ?? 'Could not refresh provisioner keys.'}
		</p>
	{/if}
	<Table>
		<caption class="sr-only">Provisioner keys</caption>
		<thead
			><tr
				><th class={thClass}>Name</th><th class={thClass}>Tags</th><th class={thClass}>Key id</th
				></tr
			></thead
		>
		<tbody>
			{#each keyList as key (key.id)}
				<tr>
					<td class={`${tdClass} font-medium`}>{key.name}</td>
					<td class={`${tdClass} font-code text-content-muted text-xs`}>
						{Object.entries(key.tags)
							.map(([name, value]) => `${name}=${value}`)
							.join(', ') || 'None'}
					</td>
					<td class={`${tdClass} font-code max-w-64 truncate text-xs`}>{key.id}</td>
				</tr>
			{/each}
		</tbody>
	</Table>
{:else if $keys.isPending}
	<p class="text-content-muted text-sm" role="status">Loading provisioner keys…</p>
{:else if $keys.isError}
	<EmptyState
		title="Provisioner keys unavailable"
		description={$keys.error?.message ?? 'Could not load provisioner keys.'}
	>
		<Button variant="outline" onclick={() => void $keys.refetch()}>Try again</Button>
	</EmptyState>
{:else}
	<EmptyState
		title="No provisioner keys"
		description="No scoped provisioner credentials have been created."
	/>
{/if}

<div class="mt-5">
	<EmptyState
		title="Key changes unavailable"
		description="Create and delete mutation factories are required. No key has been created, displayed, or revoked."
	/>
</div>
