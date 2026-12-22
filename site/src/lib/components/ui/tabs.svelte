<script lang="ts">
	import { cn } from '$lib/utils';
	import type { Snippet } from 'svelte';

	interface TabItem {
		value: string;
		label: string;
	}

	interface Props {
		tabs: TabItem[];
		value: string;
		children?: Snippet;
	}

	let { tabs, value = $bindable(), children }: Props = $props();
</script>

<div class="border-line flex gap-1 border-b" role="tablist">
	{#each tabs as tab (tab.value)}
		<button
			role="tab"
			aria-selected={value === tab.value}
			onclick={() => (value = tab.value)}
			class={cn(
				'-mb-px border-b-2 px-3 py-2 text-sm transition-colors',
				value === tab.value
					? 'border-action text-content font-medium'
					: 'text-content-muted hover:text-content border-transparent'
			)}
		>
			{tab.label}
		</button>
	{/each}
</div>

<div class="pt-4">
	{@render children?.()}
</div>
