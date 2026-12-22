<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { createQuery } from '@tanstack/svelte-query';
	import Button from '$lib/components/ui/button.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import StatusChip from '$lib/components/status-chip.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { workspacesQueryOptions } from '$lib/api/queries/workspaces';
	import { CONTROL_PLANE_DESCRIPTION, CONTROL_PLANE_TITLE, errorPresentation } from '$lib/status';
	import { workspaceHref } from '$lib/urls';

	const workspaces = createQuery(() => workspacesQueryOptions());
	const items = $derived(workspaces.data ?? []);

	// Prebuild pool members are workspaces too; when the list contains any
	// (visible to whoever owns them), a local filter keeps them out of the
	// human view. The server list endpoint ignores filters, so this is a
	// client-side projection, not a query change.
	const hasPrebuilt = $derived(items.some((ws) => ws.is_prebuild));
	let hidePrebuilt = $state(false);
	const visibleItems = $derived(hidePrebuilt ? items.filter((ws) => !ws.is_prebuild) : items);

	// A 404 on this list route means the workspaces router is not mounted yet
	// (a mounted list answers 200 even when empty), so it reads as the honest
	// control-plane state, not "nothing found".
	// Named away from `state`: a local `state` binding makes the compiler
	// read the `$state` rune as a store subscription to it.
	const presentation = $derived(errorPresentation(workspaces.error, true));
	const unavailable = $derived(presentation.kind === 'unavailable');
	const errorTitle = $derived(unavailable ? CONTROL_PLANE_TITLE : 'Workspaces unavailable');
	const errorDescription = $derived(
		unavailable ? CONTROL_PLANE_DESCRIPTION : presentation.description
	);

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<div class="mb-6 flex items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Workspaces</h1>
		<p class="text-content-muted text-sm">Your development environments on this deployment.</p>
	</div>
	<Button onclick={() => void goto(resolve('/(app)/workspaces/new'))}>New workspace</Button>
</div>

<QueryState
	pending={workspaces.isPending}
	error={workspaces.error}
	hasData={Boolean(workspaces.data)}
	empty={visibleItems.length === 0}
	loadingText="Loading workspaces…"
	{errorTitle}
	{errorDescription}
	notFoundTitle={errorTitle}
	notFoundDescription={errorDescription}
	actionHref="/workspaces/new"
	actionLabel="New workspace"
>
	{#if hasPrebuilt}
		<label class="text-content-muted mb-3 flex items-center gap-2 text-sm">
			<input type="checkbox" class="accent-[var(--ld-action)]" bind:checked={hidePrebuilt} />
			Hide prebuilt pool members
		</label>
	{/if}
	<Table>
		<caption class="sr-only">Your development workspaces</caption>
		<thead>
			<tr>
				<th class={thClass}>Name</th>
				<th class={thClass}>Owner</th>
				<th class={thClass}>Template</th>
				<th class={thClass}>Status</th>
				<th class={thClass}>Updated</th>
			</tr>
		</thead>
		<tbody>
			{#each visibleItems as ws (ws.id)}
				<tr>
					<td class={tdClass}>
						<a
							class="text-action font-medium hover:underline"
							href={resolve(workspaceHref({ owner: ws.owner.username, workspace: ws.name }))}
						>
							{ws.name}
						</a>
						{#if ws.is_prebuild}
							<span class="text-content-faint border-line ml-2 rounded border px-1.5 py-0.5 text-xs"
								>prebuilt</span
							>
						{/if}
					</td>
					<td class={tdClass}>@{ws.owner.username}</td>
					<td class={tdClass}>
						<a
							class="text-content-muted hover:text-content"
							href={resolve('/(app)/templates/[name]', { name: ws.template_name })}
						>
							{ws.template_name}
						</a>
					</td>
					<td class={tdClass}>
						<StatusChip status={ws.status} />
						{#if ws.dormant_at}
							<span class="text-content-faint ml-2 text-xs">dormant</span>
						{:else if ws.deleting_at}
							<span class="text-content-faint ml-2 text-xs">deletion queued</span>
						{/if}
					</td>
					<td class={`${tdClass} text-content-muted`}
						>{ws.latest_build?.updated_at ?? ws.updated_at}</td
					>
				</tr>
			{/each}
		</tbody>
	</Table>
</QueryState>
