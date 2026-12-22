<script lang="ts">
	import type { Snippet } from 'svelte';
	import Wordmark from '$lib/components/wordmark.svelte';

	let { children }: { children: Snippet } = $props();
</script>

<div class="bg-canvas flex min-h-full flex-col items-center justify-center gap-6 p-6">
	<Wordmark href="/login" />
	<div class="w-full max-w-sm">
		{@render children()}
	</div>
</div>
