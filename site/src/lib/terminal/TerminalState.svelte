<script lang="ts">
	import type { Snippet } from 'svelte';
	import EmptyState from '$lib/components/empty-state.svelte';

	interface Props {
		title: string;
		description: string;
		children?: Snippet;
	}

	let { title, description, children }: Props = $props();
</script>

<div class="flex flex-1 items-center justify-center p-6">
	<EmptyState {title} {description}>
		{#if children}
			<div class="flex flex-wrap justify-center gap-2">
				{@render children()}
			</div>
		{/if}
	</EmptyState>
</div>
