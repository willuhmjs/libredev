<script lang="ts">
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
</script>

<h1 class="text-content text-lg font-semibold">SSH keys</h1>
<p class="text-content-muted mt-1 text-sm">Git SSH keys associated with your account.</p>

<Card class="mt-6 p-5">
	<EmptyState
		title="SSH key management unavailable"
		description="No SSH-key query factory or stable key-management route is available. No key has been generated, imported, or deleted."
	/>
</Card>
