<script lang="ts">
	import { statusChipClass } from '$lib/status';
	import { cn } from '$lib/utils';

	interface Props {
		/** Wire status string (workspace or job status); unknown reads neutral. */
		status: string;
		label?: string;
		class?: string;
	}

	let { status, label = undefined, class: className = '' }: Props = $props();
</script>

<span
	class={cn(
		'border-line inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs',
		statusChipClass(status),
		className
	)}
>
	<span class="size-1.5 rounded-full bg-current" aria-hidden="true"></span>
	{label ?? status}
</span>
