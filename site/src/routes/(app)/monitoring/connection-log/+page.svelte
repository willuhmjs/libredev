<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { auditLogsQueryOptions } from '$lib/api/queries/directories';
	import Button from '$lib/components/ui/button.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Table from '$lib/components/ui/table.svelte';

	const audit = createQuery(auditLogsQueryOptions());
	const entries = $derived($audit.data ?? []);
	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<div class="mb-6 flex flex-wrap items-start justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Connection log</h1>
		<p class="text-content-muted text-sm">Audit context for workspace and template activity</p>
	</div>
	<Button variant="outline" loading={$audit.isFetching} onclick={() => void $audit.refetch()}
		>Refresh</Button
	>
</div>

<p
	class="border-line bg-surface text-content-muted mb-5 rounded-md border p-4 text-sm"
	role="status"
>
	Live connection streaming is unavailable. Recent audit events are shown as context only, with no
	connection-log polling.
</p>

{#if entries.length > 0}
	{#if $audit.isError}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {$audit.error?.message ?? 'Could not refresh audit events.'}
		</p>
	{/if}
	<Table>
		<caption class="sr-only">Recent audit events</caption>
		<thead
			><tr
				><th class={thClass}>Time</th><th class={thClass}>Action</th><th class={thClass}
					>Resource</th
				><th class={thClass}>Actor</th><th class={thClass}>Status</th></tr
			></thead
		>
		<tbody>
			{#each entries as entry (entry.id)}
				<tr>
					<td class={`${tdClass} font-code text-xs whitespace-nowrap`}>{entry.time}</td>
					<td class={tdClass}>{entry.action}</td>
					<td class={tdClass}
						>{entry.resource_type}<span class="font-code text-content-muted block text-xs"
							>{entry.resource_id || 'Not reported'}</span
						></td
					>
					<td class={tdClass}>{entry.user?.username ?? 'System'}</td>
					<td class={tdClass}>{entry.status_code}</td>
				</tr>
			{/each}
		</tbody>
	</Table>
{:else if $audit.isPending}
	<p class="text-content-muted text-sm" role="status">Loading audit events…</p>
{:else if $audit.isError}
	<EmptyState
		title="Audit events unavailable"
		description={$audit.error?.message ?? 'Could not load audit events.'}
	>
		<Button variant="outline" onclick={() => void $audit.refetch()}>Try again</Button>
	</EmptyState>
{:else}
	<EmptyState
		title="No audit events"
		description="The audit log returned no events for this view."
	/>
{/if}
