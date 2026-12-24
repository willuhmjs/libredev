<script lang="ts">
	import type { Snippet } from 'svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import {
		insightsErrorMessage,
		insightsPermissionDenied,
	} from '$lib/insights-dashboard';

	interface Props {
		title: string;
		pending?: boolean;
		error?: unknown;
		hasData?: boolean;
		empty?: boolean;
		permissionPending?: boolean;
		permissionError?: unknown;
		permissionDenied?: boolean;
		permissionDescription?: string;
		loadingText?: string;
		emptyTitle?: string;
		emptyDescription?: string;
		/**
		 * Honest disclosure rendered above loaded data (for example the
		 * unknown-end-user note for per-user reports). Never shown while
		 * loading, failing, empty, or denied — there is no data to qualify.
		 */
		notice?: string;
		onRetry?: () => void;
		children?: Snippet;
	}

	let {
		title,
		pending = false,
		error = undefined,
		hasData = false,
		empty = false,
		permissionPending = false,
		permissionError = undefined,
		permissionDenied = false,
		permissionDescription = 'You do not have permission to read this report.',
		loadingText = 'Loading report…',
		emptyTitle = 'No data for this window',
		emptyDescription = undefined,
		notice = undefined,
		onRetry = undefined,
		children,
	}: Props = $props();

	const denied = $derived(
		permissionDenied || insightsPermissionDenied(error) || insightsPermissionDenied(permissionError)
	);
	const failure = $derived(
		permissionError ?? error ?? (denied ? new Error(permissionDescription) : undefined)
	);
	const waiting = $derived(!denied && !permissionError && (permissionPending || pending));
	const errorTitle = $derived(denied ? 'Permission required' : 'Report unavailable');
	const errorDescription = $derived(
		denied && !permissionError
			? permissionDescription
			: insightsErrorMessage(failure, 'The request failed. Try again.')
	);
	const viewState = $derived(
		denied && !hasData
			? 'permission'
			: waiting && !hasData
				? 'loading'
				: failure && !hasData
					? 'error'
					: empty
						? 'empty'
						: 'data'
	);
	const showNotice = $derived(Boolean(notice) && viewState === 'data');
</script>

<section
	class="border-line bg-surface rounded-lg border p-4"
	aria-label={title}
	data-state={viewState}
>
	<h2 class="text-content text-sm font-semibold">{title}</h2>
	{#if showNotice}
		<p class="text-content-muted mt-1 text-xs" data-notice="true">{notice}</p>
	{/if}
	{#if denied && !hasData}
		<div class="mt-3" role="status">
			<EmptyState title="Permission required" description={permissionDescription} />
		</div>
	{:else}
		<div class="mt-3">
			<QueryState
				pending={waiting}
				error={failure}
				hasData={hasData}
				empty={empty}
				loadingText={loadingText}
				loadingVariant="card"
				loadingRows={2}
				onRetry={onRetry}
				errorTitle={errorTitle}
				errorDescription={errorDescription}
				emptyTitle={emptyTitle}
				emptyDescription={emptyDescription}
			>
				{@render children?.()}
			</QueryState>
		</div>
	{/if}
</section>
