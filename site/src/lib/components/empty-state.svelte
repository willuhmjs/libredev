<script lang="ts">
	import type { Snippet } from 'svelte';

	interface Props {
		title: string;
		description?: string;
		children?: Snippet;
	}

	let { title, description, children }: Props = $props();
</script>

<div
	class="ld-fade-in border-line flex flex-col items-center justify-center rounded-lg border border-dashed px-6 py-16 text-center"
>
	<p class="text-content text-sm font-medium">{title}</p>
	{#if description}
		<p class="text-content-muted mt-1 max-w-md text-sm">{description}</p>
	{/if}
	{#if children}
		<div class="mt-4">
			{@render children()}
		</div>
	{/if}
</div>
