<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import type { Snippet } from 'svelte';
	import { ApiError } from '$lib/api/client';
	import EmptyState from '$lib/components/empty-state.svelte';
	import LoadingSkeleton from '$lib/components/loading-skeleton.svelte';
	import Button from '$lib/components/ui/button.svelte';

	interface Props {
		pending?: boolean;
		error?: unknown;
		hasData?: boolean;
		empty?: boolean;
		notFound?: boolean;
		loadingText?: string;
		loadingVariant?: 'card' | 'table' | 'form' | 'detail' | 'list';
		loadingRows?: number;
		retryLabel?: string;
		onRetry?: () => void;
		errorTitle?: string;
		errorDescription?: string;
		emptyTitle?: string;
		emptyDescription?: string;
		notFoundTitle?: string;
		notFoundDescription?: string;
		actionHref?: `/${string}`;
		actionLabel?: string;
		children?: Snippet;
	}

	let {
		pending = false,
		error = undefined,
		hasData = false,
		empty = false,
		notFound = false,
		loadingText = 'Loading…',
		loadingVariant = 'card',
		loadingRows = 4,
		retryLabel = 'Try again',
		onRetry = undefined,
		errorTitle = 'Could not load data',
		errorDescription = 'The request failed. Try again.',
		emptyTitle = 'No results',
		emptyDescription = undefined,
		notFoundTitle = 'Not found',
		notFoundDescription = undefined,
		actionHref = undefined,
		actionLabel = undefined,
		children,
	}: Props = $props();

	const missing = $derived(error instanceof ApiError && error.status === 404);
	const errorMessage = $derived(error instanceof Error ? error.message : undefined);

	function followAction(): void {
		if (actionHref) void goto(resolve(actionHref));
	}
</script>

{#snippet action()}
	{#if (actionHref && actionLabel) || onRetry}
		<div class="flex flex-wrap items-center justify-center gap-2">
			{#if actionHref && actionLabel}
				<Button variant="outline" onclick={followAction}>{actionLabel}</Button>
			{/if}
			{#if onRetry}
				<Button variant="outline" onclick={() => onRetry?.()}>{retryLabel}</Button>
			{/if}
		</div>
	{/if}
{/snippet}

{#if notFound || (missing && !hasData)}
	<EmptyState
		title={notFoundTitle}
		description={notFoundDescription ??
			errorMessage ??
			'The requested resource does not exist or is not accessible.'}
	>
		{@render action()}
	</EmptyState>
{:else if pending && !hasData}
	<LoadingSkeleton variant={loadingVariant} rows={loadingRows} label={loadingText} />
{:else if error && !hasData}
	<div role="alert">
		<EmptyState title={errorTitle} description={errorMessage ?? errorDescription}>
			{@render action()}
		</EmptyState>
	</div>
{:else}
	{#if error}
		<div
			class="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-md border border-[var(--ld-danger)] p-3"
			role="alert"
		>
			<div>
				<p class="text-sm font-medium text-[var(--ld-danger)]">{errorTitle}</p>
				<p class="text-content-muted mt-1 text-sm">{errorMessage ?? errorDescription}</p>
			</div>
			{#if onRetry}
				<Button size="sm" variant="outline" onclick={() => onRetry?.()}>{retryLabel}</Button>
			{/if}
		</div>
	{/if}
	{#if empty}
		<EmptyState title={emptyTitle} description={emptyDescription}>
			{@render action()}
		</EmptyState>
	{:else}
		{@render children?.()}
	{/if}
{/if}
