<script lang="ts">
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import Button from '$lib/components/ui/button.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { auditLogsQueryOptions } from '$lib/api/queries/directories';

	const logs = createQuery(() => auditLogsQueryOptions());
	const queryClient = useQueryClient();

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<div class="mb-6 flex items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Audit log</h1>
		<p class="text-content-muted text-sm">
			Who changed what, with immutable history. Filters:
			<code class="font-code text-xs">username: user: action: resource_type:</code>
		</p>
	</div>
	<Button variant="outline" onclick={() => void queryClient.refetchQueries({ queryKey: ['audit'] })}
		>Refresh</Button
	>
</div>

{#if logs.data && logs.data.length > 0}
	<Table>
		<thead>
			<tr>
				<th class={thClass}>Time</th>
				<th class={thClass}>User</th>
				<th class={thClass}>Action</th>
				<th class={thClass}>Resource</th>
				<th class={thClass}>Status</th>
			</tr>
		</thead>
		<tbody>
			{#each logs.data as entry (entry.id)}
				<tr>
					<td class={`${tdClass} font-code text-xs`}>{entry.time}</td>
					<td class={tdClass}>{entry.user?.username ?? '—'}</td>
					<td class={`${tdClass} font-medium`}>{entry.action}</td>
					<td class={`${tdClass} text-content-muted`}>{entry.resource_type}</td>
					<td class={tdClass}>{entry.status_code}</td>
				</tr>
			{/each}
		</tbody>
	</Table>
{:else if logs.isPending}
	<p class="text-content-muted text-sm">Loading audit log…</p>
{:else}
	<EmptyState
		title="No audit entries yet"
		description="Every mutating API call records an immutable audit entry."
	/>
{/if}
