<script lang="ts">
	import { page } from '$app/stores';
	import { workspaceByNameQueryOptions } from '$lib/api/queries/workspaces';
	import type { User } from '$lib/api/types.gen';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { resolveOwner } from '$lib/guard';
	import { reactiveQuery } from '$lib/query.svelte';
	import { parseWorkspaceSegment } from '$lib/urls';

	const me: User | null | undefined = $derived($page.data.me);
	const owner = $derived(resolveOwner($page.params.owner, me));
	const workspaceName = $derived(parseWorkspaceSegment($page.params.workspace ?? '').name);
	const workspace = reactiveQuery(() => workspaceByNameQueryOptions(owner, workspaceName));
</script>

{#if $workspace.data}
	{@const ws = $workspace.data}
	<h2 class="text-content text-base font-semibold">General</h2>
	<p class="text-content-muted mt-1 text-sm">Workspace identity and current build state.</p>
	{#if $workspace.isError}
		<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {$workspace.error?.message ?? 'Could not refresh the workspace.'}
		</p>
	{/if}
	<Card class="mt-5 p-5">
		<dl class="space-y-3 text-sm">
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Name</dt>
				<dd>{ws.name}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Owner</dt>
				<dd>@{ws.owner.username}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Template</dt>
				<dd>{ws.template_name}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Status</dt>
				<dd class="ld-status--{ws.status}">{ws.status}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Latest build</dt>
				<dd>{ws.latest_build ? `#${ws.latest_build.build_number}` : 'No build recorded'}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Created</dt>
				<dd>{ws.created_at}</dd>
			</div>
		</dl>
	</Card>
	<Card class="mt-5 p-5">
		<div class="flex items-center justify-between gap-4">
			<h3 class="text-content text-sm font-semibold">Rename workspace</h3>
			<span class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs"
				>Unavailable</span
			>
		</div>
		<p class="text-content-muted mt-2 text-sm">
			A workspace-update mutation factory is required. The current name has not been changed.
		</p>
	</Card>
{:else if $workspace.isPending}
	<p class="text-content-muted text-sm" role="status">Loading workspace settings…</p>
{:else if $workspace.isError}
	<EmptyState
		title="Workspace unavailable"
		description={$workspace.error?.message ?? 'Could not load this workspace.'}
	/>
{:else}
	<EmptyState title="Workspace unavailable" description="No workspace matched this address." />
{/if}
