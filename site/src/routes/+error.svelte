<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { ApiError } from '$lib/api/client';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';

	$: error = $page.error ?? undefined;
	$: requestId = error instanceof ApiError ? error.requestId : undefined;
	$: code = error instanceof ApiError ? error.code : undefined;
</script>

<div class="flex min-h-full items-center justify-center p-6">
	<Card class="w-full max-w-md p-8 text-center">
		<p class="font-code text-content-muted text-sm">
			{$page.status}{#if code}<span class="ml-1">({code})</span>{/if}
		</p>
		<h1 class="text-content mt-2 text-lg font-semibold">
			{error?.message ?? 'Something went wrong'}
		</h1>
		{#if requestId}
			<p class="font-code text-content-faint mt-2 text-xs">request id {requestId}</p>
		{/if}
		<div class="mt-6">
			<a href={resolve('/(app)/workspaces')}>
				<Button variant="outline">Back to workspaces</Button>
			</a>
		</div>
	</Card>
</div>
