<script lang="ts">
	import { cn } from '$lib/utils';
	import type { HTMLInputAttributes } from 'svelte/elements';

	type Props = HTMLInputAttributes;

	let { value = $bindable(), class: className, ...rest }: Props = $props();
</script>

<input
	bind:value
	{...rest}
	class={cn(
		'border-line bg-surface text-content placeholder:text-content-faint h-9 w-full rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none disabled:opacity-50',
		className
	)}
/>
