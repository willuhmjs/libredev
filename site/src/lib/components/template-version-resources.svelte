<script lang="ts">
	import type { Resource } from '$lib/api/types.gen';
	import Card from '$lib/components/ui/card.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import ResourceList from './resource-list.svelte';

	let {
		resources = undefined,
		pending = false,
		error = undefined,
	}: {
		resources?: Resource[];
		pending?: boolean;
		error?: unknown;
	} = $props();
</script>

<Card class="p-5">
	<h2 class="text-content text-sm font-semibold">Resources</h2>
	<p class="text-content-muted mt-1 text-sm">
		Resources, agents, and apps declared by this version&apos;s import. Inspecting them does not
		create a workspace or apply infrastructure.
	</p>
	<QueryState
		{pending}
		{error}
		hasData={Boolean(resources)}
		empty={resources?.length === 0}
		loadingText="Loading declared resources…"
		errorTitle="Resources unavailable"
		emptyTitle="No declared resources"
		emptyDescription="The completed import did not declare any resources."
	>
		{#if resources}
			<ResourceList {resources} />
		{/if}
	</QueryState>
</Card>
