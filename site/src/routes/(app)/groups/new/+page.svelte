<script lang="ts">
	import { resolve } from '$app/paths';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">Create group</h1>
	<p class="text-content-muted text-sm">Add a directory group to an organization.</p>
</div>

<Card class="max-w-2xl p-5">
	<EmptyState
		title="Group creation unavailable"
		description="An organization-picker query and group-creation mutation factory are required. No group has been created."
	>
		<a class="text-action text-sm hover:underline" href={resolve('/groups')}>Back to groups</a>
	</EmptyState>
</Card>
