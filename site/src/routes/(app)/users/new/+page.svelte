<script lang="ts">
	import { resolve } from '$app/paths';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">Create user</h1>
	<p class="text-content-muted text-sm">Add a user and assign initial access.</p>
</div>

<Card class="max-w-2xl p-5">
	<EmptyState
		title="User creation unavailable"
		description="Organization and role picker queries plus a user-creation mutation factory are required. No user has been created or invited."
	>
		<a class="text-action text-sm hover:underline" href={resolve('/users')}>Back to users</a>
	</EmptyState>
</Card>
