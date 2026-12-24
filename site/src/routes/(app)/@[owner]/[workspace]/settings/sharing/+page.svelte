<script lang="ts">
	import { page } from '$app/stores';
	import { workspaceByNameQueryOptions } from '$lib/api/queries/workspaces';
	import type { User } from '$lib/api/types.gen';
	import EmptyState from '$lib/components/empty-state.svelte';
	import SharingPanel from '$lib/components/sharing-panel.svelte';
	import { resolveOwner } from '$lib/guard';
	import { reactiveQuery } from '$lib/query.svelte';
	import { parseWorkspaceSegment } from '$lib/urls';

	const me: User | null | undefined = $derived($page.data.me);
	const owner = $derived(resolveOwner($page.params.owner, me));
	const workspaceName = $derived(parseWorkspaceSegment($page.params.workspace ?? '').name);
	const workspace = reactiveQuery(() => workspaceByNameQueryOptions(owner, workspaceName));
</script>

<h2 class="text-content text-base font-semibold">Sharing</h2>
<p class="text-content-muted mt-1 text-sm">Collaborator access for {workspaceName}.</p>

{#if workspace.data}
	{#if workspace.isError}
		<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {workspace.error?.message ?? 'Could not refresh the workspace.'}
		</p>
	{/if}
	<SharingPanel
		resource="workspace"
		id={workspace.data.id}
		organizationId={workspace.data.organization_id}
		resourceName={workspace.data.name}
		noun="workspace"
	/>
{:else if workspace.isPending}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading sharing settings…</p>
{:else if workspace.isError}
	<div class="mt-5">
		<EmptyState
			title="Sharing unavailable"
			description={workspace.error?.message ?? 'Could not load this workspace.'}
		/>
	</div>
{:else}
	<div class="mt-5">
		<EmptyState title="Sharing unavailable" description="No workspace matched this address." />
	</div>
{/if}
