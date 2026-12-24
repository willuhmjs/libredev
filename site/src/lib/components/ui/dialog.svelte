<script module lang="ts">
	// One sequence for the whole module. The site is client-rendered only
	// (root `ssr = false`), so there is no server/client id drift, and each
	// Dialog instance mounted during the document's lifetime — including
	// dialogs mounted by later navigations — draws a fresh number, so two
	// dialogs on one page can never collide on an id. A counter is used over
	// `crypto.randomUUID()` because plain-http deployments may run outside a
	// secure context where randomUUID is undefined.
	let dialogSequence = 0;
</script>

<script lang="ts">
	import type { Snippet } from 'svelte';

	interface Props {
		open: boolean;
		title: string;
		/**
		 * Optional supporting sentence wired to the dialog through
		 * `aria-describedby`. Dialogs have no implicit name or description
		 * source, so the visible text needs an id for assistive tech to
		 * announce it; the `children` body stays unlabeled.
		 */
		description?: string;
		children?: Snippet;
		footer?: Snippet;
	}

	let {
		open = $bindable(false),
		title,
		description = undefined,
		children,
		footer,
	}: Props = $props();

	let el = $state<HTMLDialogElement | undefined>();

	// The visible title/description get per-instance ids and are referenced
	// via aria-labelledby/aria-describedby; the accessible name tracks title
	// changes (e.g. create-then-edit forms) for free because the binding is
	// reactive text, not a snapshot.
	const uid = ++dialogSequence;
	const titleId = `ld-dialog-title-${uid}`;
	const descriptionId = `ld-dialog-description-${uid}`;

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
	aria-labelledby={titleId}
	aria-describedby={description ? descriptionId : undefined}
	{onclick}
	oncancel={() => (open = false)}
	class="border-line bg-surface m-auto w-full max-w-lg rounded-lg border p-0 backdrop:bg-black/40"
>
	<div class="p-6">
		<h2 id={titleId} class="text-base font-semibold">{title}</h2>
		{#if description}
			<p id={descriptionId} class="text-content-muted mt-1 text-sm">{description}</p>
		{/if}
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
