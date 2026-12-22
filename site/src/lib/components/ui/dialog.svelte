<script lang="ts">
	import type { Snippet } from 'svelte';

	interface Props {
		open: boolean;
		title: string;
		children?: Snippet;
		footer?: Snippet;
	}

	let { open = $bindable(false), title, children, footer }: Props = $props();

	let el = $state<HTMLDialogElement | undefined>();

	$effect(() => {
		if (!el) return;
		if (open && !el.open) el.showModal();
		else if (!open && el.open) el.close();
	});

	function onclick(event: MouseEvent) {
		// Close when the click lands on the backdrop area of the dialog.
		if (event.target === event.currentTarget) open = false;
	}
</script>

<dialog
	bind:this={el}
	{onclick}
	oncancel={() => (open = false)}
	class="border-line bg-surface m-auto w-full max-w-lg rounded-lg border p-0 backdrop:bg-black/40"
>
	<div class="p-6">
		<h2 class="text-base font-semibold">{title}</h2>
		<div class="text-content-muted mt-3 text-sm">
			{@render children?.()}
		</div>
		{#if footer}
			<div class="mt-6 flex justify-end gap-2">
				{@render footer()}
			</div>
		{/if}
	</div>
</dialog>
