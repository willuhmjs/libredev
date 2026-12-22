<script lang="ts">
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
</script>

<h1 class="text-content text-lg font-semibold">Workspace schedule</h1>
<p class="text-content-muted mt-1 text-sm">
	Default start, stop, and lifetime policy for your workspaces.
</p>

<Card class="mt-6 p-5">
	<EmptyState
		title="Schedule preferences unavailable"
		description="A workspace-schedule query and mutation factory are required. Your defaults have not been loaded or changed."
	/>
</Card>
