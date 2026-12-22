<script lang="ts">
	import { resolve } from '$app/paths';
	import { cn } from '$lib/utils';
	import type { Snippet } from 'svelte';

	interface DropdownItem {
		label: string;
		href?: string;
		onSelect?: () => void;
		disabled?: boolean;
		destructive?: boolean;
		separator?: boolean;
	}

	interface Props {
		items: DropdownItem[];
		trigger: Snippet;
		align?: 'start' | 'end';
		label?: string;
		triggerClass?: string;
	}

	let { items, trigger, align = 'end', label = 'Menu', triggerClass }: Props = $props();

	let open = $state(false);
	let root = $state<HTMLDivElement | undefined>();

	$effect(() => {
		if (!open) return;
		const onPointerDown = (event: PointerEvent) => {
			if (root && !root.contains(event.target as Node)) open = false;
		};
		const onKeydown = (event: KeyboardEvent) => {
			if (event.key === 'Escape') open = false;
		};
		document.addEventListener('pointerdown', onPointerDown, true);
		window.addEventListener('keydown', onKeydown);
		return () => {
			document.removeEventListener('pointerdown', onPointerDown, true);
			window.removeEventListener('keydown', onKeydown);
		};
	});

	const itemClass = (item: { destructive?: boolean }) =>
		cn(
			'flex w-full items-center px-3 py-1.5 text-left text-sm hover:bg-canvas disabled:pointer-events-none disabled:opacity-50',
			item.destructive && 'text-[var(--ld-danger)]'
		);

	function isInternalHref(href: string): href is `/${string}` {
		return href.startsWith('/');
	}
</script>

<div class="relative" bind:this={root}>
	<button
		type="button"
		aria-haspopup="menu"
		aria-expanded={open}
		aria-label={label}
		class={cn(triggerClass)}
		onclick={() => (open = !open)}
	>
		{@render trigger()}
	</button>

	{#if open}
		<div
			role="menu"
			class={cn(
				'border-line bg-surface absolute z-[var(--ld-z-dropdown)] mt-1 min-w-44 rounded-lg border py-1 shadow-[var(--ld-shadow-md)]',
				align === 'end' ? 'right-0' : 'left-0'
			)}
		>
			{#each items as item, i (i)}
				{#if item.separator}
					<div class="border-line my-1 border-t" role="separator"></div>
				{:else if item.href}
					{#if isInternalHref(item.href)}
						<a
							role="menuitem"
							href={resolve(item.href)}
							class={itemClass(item)}
							onclick={() => (open = false)}
						>
							{item.label}
						</a>
					{:else}
						<a
							role="menuitem"
							href={item.href}
							rel="external"
							class={itemClass(item)}
							onclick={() => (open = false)}
						>
							{item.label}
						</a>
					{/if}
				{:else}
					<button
						role="menuitem"
						type="button"
						disabled={item.disabled}
						class={itemClass(item)}
						onclick={() => {
							open = false;
							item.onSelect?.();
						}}
					>
						{item.label}
					</button>
				{/if}
			{/each}
		</div>
	{/if}
</div>
