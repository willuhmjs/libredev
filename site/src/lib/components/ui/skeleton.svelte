<script lang="ts">
	import { cn } from '$lib/utils';
	import type { HTMLAttributes } from 'svelte/elements';

	type Props = HTMLAttributes<HTMLDivElement>;

	let { class: className, ...rest }: Props = $props();
</script>

<div
	{...rest}
	class={cn('ld-skeleton bg-surface-raised rounded-md', className)}
	aria-hidden="true"
></div>
