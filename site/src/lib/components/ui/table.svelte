<script lang="ts">
	import { cn } from '$lib/utils';
	import type { HTMLAttributes } from 'svelte/elements';

	type Props = HTMLAttributes<HTMLDivElement>;

	let { class: className, children, ...rest }: Props = $props();
</script>

<div {...rest} class={cn('border-line w-full overflow-x-auto rounded-lg border', className)}>
	<table class="w-full text-sm">
		{@render children?.()}
	</table>
</div>
