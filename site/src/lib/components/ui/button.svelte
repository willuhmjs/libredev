<script lang="ts">
	import { cn } from '$lib/utils';
	import type { HTMLButtonAttributes } from 'svelte/elements';

	interface Props extends HTMLButtonAttributes {
		variant?: 'default' | 'secondary' | 'outline' | 'ghost' | 'destructive';
		size?: 'default' | 'sm' | 'lg' | 'icon';
		loading?: boolean;
	}

	const base =
		'inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-md text-sm font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] disabled:pointer-events-none disabled:opacity-50';

	const variants: Record<NonNullable<Props['variant']>, string> = {
		default: 'bg-action text-action-contrast hover:bg-action-hover',
		secondary: 'border border-line bg-surface hover:bg-canvas',
		outline: 'border border-line bg-transparent hover:bg-canvas',
		ghost: 'hover:bg-canvas',
		destructive:
			'border border-[var(--ld-danger)] text-[var(--ld-danger)] hover:bg-[var(--ld-danger)] hover:text-white',
	};

	const sizes: Record<NonNullable<Props['size']>, string> = {
		default: 'h-9 px-4 py-2',
		sm: 'h-8 px-3 text-xs',
		lg: 'h-10 px-6',
		icon: 'size-9',
	};

	let {
		variant = 'default',
		size = 'default',
		loading = false,
		class: className,
		children,
		disabled,
		...rest
	}: Props = $props();
</script>

<button
	type="button"
	{...rest}
	class={cn(base, variants[variant], sizes[size], className)}
	disabled={disabled || loading}
>
	{#if loading}
		<span
			class="size-3.5 animate-spin rounded-full border-2 border-current border-t-transparent"
			aria-hidden="true"
		></span>
	{/if}
	{@render children?.()}
</button>
