<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import Card from '$lib/components/ui/card.svelte';

	const deviceCode = $derived($page.url.searchParams.get('device_code') ?? '');
</script>

<Card class="p-6">
	<div class="flex items-center justify-between gap-4">
		<h1 class="text-content text-base font-semibold">Device sign-in</h1>
		<span class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs"
			>Unavailable</span
		>
	</div>
	<p class="text-content-muted mt-2 text-sm">
		Device approval requires a device-flow query factory. No approval has been submitted.
	</p>

	{#if deviceCode}
		<dl class="mt-5 text-sm">
			<dt class="text-content-muted">Device code</dt>
			<dd class="font-code mt-1 text-xs break-all">{deviceCode}</dd>
		</dl>
	{:else}
		<p
			class="border-line text-content-muted mt-5 rounded-md border border-dashed p-4 text-sm"
			role="status"
		>
			No device code was provided.
		</p>
	{/if}

	<a class="text-action mt-6 inline-block text-sm hover:underline" href={resolve('/login')}
		>Back to sign in</a
	>
</Card>
