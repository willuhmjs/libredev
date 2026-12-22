<script lang="ts">
	import { cn } from '$lib/utils';
	import type { HTMLAttributes } from 'svelte/elements';

	type Props = HTMLAttributes<HTMLDivElement>;

	let { class: className, children, ...rest }: Props = $props();
</script>

<div
	{...rest}
	class={cn('border-line bg-surface rounded-lg border shadow-[var(--ld-shadow-sm)]', className)}
>
	{@render children?.()}
</div>
