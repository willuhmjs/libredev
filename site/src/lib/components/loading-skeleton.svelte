<script lang="ts">
	import { cn } from '$lib/utils';
	import Card from '$lib/components/ui/card.svelte';
	import Skeleton from '$lib/components/ui/skeleton.svelte';

	type Variant = 'card' | 'table' | 'form' | 'detail' | 'list';

	interface Props {
		variant?: Variant;
		rows?: number;
		label?: string;
		class?: string;
	}

	let { variant = 'card', rows = 4, label = 'Loading…', class: className = '' }: Props = $props();

	const rowCount = $derived(Math.max(1, Math.min(Math.trunc(rows) || 1, 20)));
	const widths = ['w-11/12', 'w-4/5', 'w-10/12', 'w-3/4', 'w-5/6'];
</script>

<div class={cn('ld-fade-in w-full', className)} role="status" aria-live="polite" aria-label={label}>
	<span class="sr-only">{label}</span>

	{#if variant === 'table'}
		<div class="border-line bg-surface overflow-hidden rounded-lg border" aria-hidden="true">
			<div class="bg-surface-raised grid grid-cols-4 gap-4 px-4 py-3">
				{#each Array(4).keys() as index (index)}
					<Skeleton class="h-3 {index === 0 ? 'w-2/3' : 'w-1/2'}" />
				{/each}
			</div>
			{#each Array(rowCount).keys() as row (row)}
				<div class="border-line grid grid-cols-4 gap-4 border-t px-4 py-4">
					{#each Array(4).keys() as column (column)}
						<Skeleton class="h-4 {column === 0 ? widths[row % widths.length] : 'w-3/5'}" />
					{/each}
				</div>
			{/each}
		</div>
	{:else if variant === 'form'}
		<Card class="max-w-2xl space-y-5 p-5" aria-hidden="true">
			{#each Array(Math.min(rowCount, 5)).keys() as row (row)}
				<div class="space-y-2">
					<Skeleton class="h-3 {row % 2 === 0 ? 'w-28' : 'w-36'}" />
					<Skeleton class="h-9 w-full" />
					{#if row === 0}
						<Skeleton class="h-3 w-2/3" />
					{/if}
				</div>
			{/each}
			<div class="flex justify-end gap-2 pt-2">
				<Skeleton class="h-9 w-20" />
				<Skeleton class="h-9 w-28" />
			</div>
		</Card>
	{:else if variant === 'detail'}
		<div class="space-y-5" aria-hidden="true">
			<div class="space-y-2">
				<Skeleton class="h-6 w-56 max-w-full" />
				<Skeleton class="h-4 w-80 max-w-full" />
			</div>
			<Card class="space-y-4 p-5">
				{#each Array(rowCount).keys() as row (row)}
					<div class="grid grid-cols-1 gap-3 sm:grid-cols-3 sm:items-center">
						<Skeleton class="h-4 w-24" />
						<Skeleton class="h-4 {widths[row % widths.length]} sm:col-span-2" />
					</div>
				{/each}
			</Card>
			<div class="flex gap-2">
				<Skeleton class="h-9 w-28" />
				<Skeleton class="h-9 w-24" />
			</div>
		</div>
	{:else if variant === 'list'}
		<div class="space-y-3" aria-hidden="true">
			{#each Array(rowCount).keys() as row (row)}
				<Card class="flex items-center gap-3 p-4">
					<Skeleton class="size-10 shrink-0 rounded-full" />
					<div class="min-w-0 flex-1 space-y-2">
						<Skeleton class="h-4 {widths[row % widths.length]}" />
						<Skeleton class="h-3 w-1/2" />
					</div>
					<Skeleton class="h-6 w-16 shrink-0 rounded-full" />
				</Card>
			{/each}
		</div>
	{:else}
		<div class="space-y-4" aria-hidden="true">
			<div class="space-y-2">
				<Skeleton class="h-5 w-44 max-w-full" />
				<Skeleton class="h-3 w-72 max-w-full" />
			</div>
			<div class="grid gap-4 md:grid-cols-2">
				{#each Array(Math.min(rowCount, 4)).keys() as row (row)}
					<Card class="space-y-3 p-5">
						<div class="flex items-center justify-between gap-3">
							<Skeleton class="h-4 w-1/2" />
							<Skeleton class="h-5 w-16 rounded-full" />
						</div>
						<Skeleton class="h-3 w-full" />
						<Skeleton class="h-3 {widths[row % widths.length]}" />
						<Skeleton class="h-8 w-24" />
					</Card>
				{/each}
			</div>
		</div>
	{/if}
</div>
