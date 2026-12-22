<script lang="ts">
	import { cn } from '$lib/utils';
	import { dismissToast, toasts, type ToastKind } from '$lib/toast';

	const kindClass: Record<ToastKind, string> = {
		success: 'border-l-[var(--ld-success)]',
		error: 'border-l-[var(--ld-danger)]',
		info: 'border-l-[var(--ld-info)]',
	};
</script>

<div class="fixed right-4 bottom-4 z-[var(--ld-z-toast)] flex w-80 flex-col gap-2">
	{#each $toasts as t (t.id)}
		<div
			role="status"
			class={cn(
				'toast-item border-line bg-surface-raised rounded-md border border-l-4 p-3 shadow-[var(--ld-shadow-md)]',
				kindClass[t.kind]
			)}
		>
			<div class="flex items-start justify-between gap-3">
				<div class="min-w-0">
					<p class="text-sm font-medium">{t.title}</p>
					{#if t.description}
						<p class="text-content-muted mt-0.5 text-xs">{t.description}</p>
					{/if}
				</div>
				<button
					type="button"
					class="text-content-muted hover:text-content shrink-0"
					aria-label="Dismiss notification"
					onclick={() => dismissToast(t.id)}
				>
					&#x2715;
				</button>
			</div>
		</div>
	{/each}
</div>
