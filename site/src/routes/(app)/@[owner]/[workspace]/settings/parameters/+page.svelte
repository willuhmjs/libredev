<script lang="ts">
	import { page } from '$app/stores';
	import { workspaceByNameQueryOptions } from '$lib/api/queries/workspaces';
	import type { User } from '$lib/api/types.gen';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { resolveOwner } from '$lib/guard';
	import { reactiveQuery } from '$lib/query.svelte';
	import { parseWorkspaceSegment } from '$lib/urls';

	const me: User | null | undefined = $derived($page.data.me);
	const owner = $derived(resolveOwner($page.params.owner, me));
	const workspaceName = $derived(parseWorkspaceSegment($page.params.workspace ?? '').name);
	const workspace = reactiveQuery(() => workspaceByNameQueryOptions(owner, workspaceName));
</script>

<h2 class="text-content text-base font-semibold">Parameters</h2>
<p class="text-content-muted mt-1 text-sm">Effective build parameters for {workspaceName}.</p>

{#if $workspace.data}
	{#if $workspace.isError}
		<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {$workspace.error?.message ?? 'Could not refresh the workspace.'}
		</p>
	{/if}
	<div class="mt-5">
		<EmptyState
			title="Build parameters are not served yet"
			description="The delivered API has no read endpoint for a live workspace's effective build parameters, so none are shown or edited."
		/>
	</div>
{:else if $workspace.isPending}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading workspace…</p>
{:else if $workspace.isError}
	<div class="mt-5">
		<EmptyState
			title="Workspace unavailable"
			description={$workspace.error?.message ?? 'Could not load this workspace.'}
		/>
	</div>
{:else}
	<div class="mt-5">
		<EmptyState title="Workspace unavailable" description="No workspace matched this address." />
	</div>
{/if}
