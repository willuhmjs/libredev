<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { provisionersQueryOptions } from '$lib/api/queries/directories';
	import type { ProvisionerStatus } from '$lib/api/types.gen';

	// Daemon inventory polls at 10 s (heartbeat driven, spec 12).
	const provisioners = createQuery(() => provisionersQueryOptions());

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';

	function statusClass(status: ProvisionerStatus | null): string {
		if (status === 'idle') return 'text-[var(--ld-success)]';
		if (status === 'busy') return 'text-[var(--ld-warning)]';
		return 'text-content-muted';
	}
</script>

<div class="mb-6 flex items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Provisioners</h1>
		<p class="text-content-muted text-sm">
			Daemon inventory serving template and workspace builds.
		</p>
	</div>
</div>

{#if provisioners.data && provisioners.data.length > 0}
	<Table>
		<thead>
			<tr>
				<th class={thClass}>Name</th>
				<th class={thClass}>Status</th>
				<th class={thClass}>Tags</th>
			</tr>
		</thead>
		<tbody>
			{#each provisioners.data as daemon (daemon.id)}
				<tr>
					<td class={`${tdClass} font-medium`}>{daemon.name}</td>
					<td class={`${tdClass} ${statusClass(daemon.status)}`}>{daemon.status ?? 'unknown'}</td>
					<td class={`${tdClass} font-code text-content-muted text-xs`}>
						{Object.entries(daemon.tags ?? {})
							.map(([k, v]) => `${k}=${v}`)
							.join(' ') || '—'}
					</td>
				</tr>
			{/each}
		</tbody>
	</Table>
{:else if provisioners.isPending}
	<p class="text-content-muted text-sm">Loading provisioner daemons…</p>
{:else}
	<EmptyState
		title="No provisioner daemons connected"
		description="Start one with libredev provisioner start using a scoped provisioner key (ldv_pr_ token)."
	/>
{/if}

<div class="mt-6">
	<Card class="p-5">
		<h2 class="text-content text-sm font-semibold">Provisioner keys</h2>
		<p class="text-content-muted mt-2 text-sm">
			Manage keys on the keys page; provisioners exchange a key for a session token. Keys are shown
			once at creation.
		</p>
	</Card>
</div>
