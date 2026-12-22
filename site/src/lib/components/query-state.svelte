<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import type { Snippet } from 'svelte';
	import { ApiError } from '$lib/api/client';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Button from '$lib/components/ui/button.svelte';

	interface Props {
		pending?: boolean;
		error?: unknown;
		hasData?: boolean;
		empty?: boolean;
		notFound?: boolean;
		loadingText?: string;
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
</script>

{#snippet action()}
	{#if actionHref && actionLabel}
		{@const href = resolve(actionHref)}
		<Button variant="outline" onclick={() => void goto(href)}>{actionLabel}</Button>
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
	<p class="text-content-muted text-sm" role="status">{loadingText}</p>
{:else if error && !hasData}
	<div role="alert">
		<EmptyState title={errorTitle} description={errorMessage ?? errorDescription}>
			{@render action()}
		</EmptyState>
	</div>
{:else}
	{#if error}
		<div class="mb-4 rounded-md border border-[var(--ld-danger)] p-3" role="alert">
			<p class="text-sm font-medium text-[var(--ld-danger)]">{errorTitle}</p>
			<p class="text-content-muted mt-1 text-sm">{errorMessage ?? errorDescription}</p>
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
