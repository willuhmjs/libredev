<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import Card from '$lib/components/ui/card.svelte';

	const hasRequest = $derived(
		Boolean($page.url.searchParams.get('device_code') || $page.url.searchParams.get('state'))
	);
</script>

<Card class="p-6">
	<div class="flex items-center justify-between gap-4">
		<h1 class="text-content text-base font-semibold">CLI authorization</h1>
		<span class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs"
			>Unavailable</span
		>
	</div>
	<p class="text-content-muted mt-2 text-sm">
		CLI consent requires an OAuth2 authorization mutation factory. No token has been approved or
		displayed.
	</p>
	<p
		class="border-line text-content-muted mt-5 rounded-md border border-dashed p-4 text-sm"
		role="status"
	>
		{hasRequest
			? 'Authorization request details were provided.'
			: 'No authorization request was provided.'}
	</p>
	<a class="text-action mt-6 inline-block text-sm hover:underline" href={resolve('/workspaces')}
		>Return to workspaces</a
	>
</Card>
