<script lang="ts">
	import { resolve } from '$app/paths';
	import { NOTIFICATIONS_HREF } from '$lib/urls';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
</script>

<h1 class="text-content text-lg font-semibold">Notifications</h1>
<p class="text-content-muted mt-1 text-sm">
	Delivery settings for your account. The in-app inbox is the only channel today.
</p>

<Card class="mt-6 p-5">
	<EmptyState
		title="Inbox-only delivery"
		description="Every notification you receive arrives in your inbox, and the inbox cannot be turned off. The server stores no delivery-channel or per-template preferences, so there is nothing to change here."
	>
		<a class="text-action text-sm font-medium" href={resolve(NOTIFICATIONS_HREF)}>Open the inbox</a>
	</EmptyState>
</Card>
