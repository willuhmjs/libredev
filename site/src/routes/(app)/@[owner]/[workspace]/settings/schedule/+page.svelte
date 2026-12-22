<script lang="ts">
	import { page } from '$app/stores';
	import { workspaceByNameQueryOptions } from '$lib/api/queries/workspaces';
	import type { User } from '$lib/api/types.gen';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { resolveOwner } from '$lib/guard';
	import { reactiveQuery } from '$lib/query.svelte';
	import { formatDurationMs } from '$lib/status';
	import { parseWorkspaceSegment } from '$lib/urls';

	const me: User | null | undefined = $derived($page.data.me);
	const owner = $derived(resolveOwner($page.params.owner, me));
	const workspaceName = $derived(parseWorkspaceSegment($page.params.workspace ?? '').name);
	const workspace = reactiveQuery(() => workspaceByNameQueryOptions(owner, workspaceName));
</script>

<h2 class="text-content text-base font-semibold">Schedule</h2>
<p class="text-content-muted mt-1 text-sm">Autostart and shutdown policy for {workspaceName}.</p>

{#if $workspace.data}
	{@const ws = $workspace.data}
	{#if $workspace.isError}
		<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {$workspace.error?.message ?? 'Could not refresh the workspace.'}
		</p>
	{/if}
	<Card class="mt-5 p-5">
		<dl class="space-y-3 text-sm">
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Autostart schedule</dt>
				<dd>{ws.autostart_schedule ?? 'Not scheduled'}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Next start</dt>
				<dd>{ws.next_start_at ?? 'Not scheduled'}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Last used</dt>
				<dd>{ws.last_used_at}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Automatic deadline (TTL)</dt>
				<dd>{formatDurationMs(ws.ttl_ms) ?? 'No deadline'}</dd>
			</div>
		</dl>
	</Card>
	<div class="mt-5">
		<EmptyState
			title="Schedule editing unavailable"
			description="No workspace-update endpoint is served yet, so autostart and TTL are read-only here. The displayed policy has not been changed."
		/>
	</div>
{:else if $workspace.isPending}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading schedule…</p>
{:else if $workspace.isError}
	<div class="mt-5">
		<EmptyState
			title="Schedule unavailable"
			description={$workspace.error?.message ?? 'Could not load this workspace.'}
		/>
	</div>
{:else}
	<div class="mt-5">
		<EmptyState title="Schedule unavailable" description="No workspace matched this address." />
	</div>
{/if}
