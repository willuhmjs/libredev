<script lang="ts">
	import { useQueryClient } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import {
		followListeningPorts,
		listeningPortsQueryOptions,
		releaseListeningPorts,
		subscribeListeningPortsStatus,
	} from '$lib/api/queries/ports';
	import type { StreamStatus } from '$lib/api/stream';
	import type { WorkspaceAgent } from '$lib/api/types.gen';
	import { reactiveQuery } from '$lib/query.svelte';
	import { portsStreamLabel, portsViewState } from '$lib/ports-view';

	interface Props {
		owner: string;
		workspace: string;
		/** The agent whose reported listeners are shown (root or child). */
		agent: WorkspaceAgent;
		/** Optional provenance line, e.g. "dev container · under main". */
		note?: string;
	}

	let { owner, workspace, agent, note = '' }: Props = $props();

	const queryClient = useQueryClient();
	// Depend on the id string, not the agent object (same rule as the
	// devcontainers panel): workspace refetches must not tear this query down.
	const agentId = $derived(agent.id);
	const report = reactiveQuery(() => listeningPortsQueryOptions(agentId));
	let streamStatus = $state<StreamStatus>('idle');

	// Keep one authorized watch per mounted agent panel. The query layer
	// refcounts multiple panels and closes the transport after the last ref.
	$effect(() => {
		followListeningPorts(agentId, queryClient);
		const unsubscribe = subscribeListeningPortsStatus(agentId, (status) => {
			streamStatus = status;
		});
		return () => {
			unsubscribe();
			releaseListeningPorts(agentId);
		};
	});

	const data = $derived(report.data);
	const ports = $derived(data?.ports ?? []);
	const stale = $derived(Boolean(data?.stale));

	const error = $derived(report.error);
	// A 403 here is the workspace-connect denial (reads are as strict as
	// forwarding); say so instead of showing a generic failure.
	const forbidden = $derived(error instanceof ApiError && error.status === 403);
	const failure = $derived(
		error && !forbidden ? ((error as Error).message ?? String(error)) : null
	);
	const viewState = $derived(
		portsViewState({ data, pending: report.isPending, forbidden, failure })
	);
	const streamLabel = $derived(portsStreamLabel(streamStatus));

	function relativeAge(iso: string | null): string | null {
		if (!iso) return null;
		const at = Date.parse(iso);
		if (Number.isNaN(at)) return null;
		const seconds = Math.max(0, Math.round((Date.now() - at) / 1000));
		if (seconds < 60) return `${seconds}s ago`;
		if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
		return `${Math.round(seconds / 3600)}h ago`;
	}
</script>

<div class="border-line rounded-lg border p-3">
	<div class="flex items-center justify-between gap-2">
		<h3 class="text-content text-sm font-semibold">{agent.name}</h3>
		{#if data?.collected_at}
			<span class="text-content-faint font-code text-xs">
				scanned {relativeAge(data.collected_at)}
			</span>
		{/if}
	</div>
	{#if note}
		<!-- Provenance only: a child's report comes from the child's own scanner. -->
		<p class="text-content-faint mt-1 text-xs" data-agent-note="dev-container">{note}</p>
	{/if}

	{#if viewState === 'loading'}
		<p class="text-content-muted mt-2 text-sm" role="status">Loading ports…</p>
	{:else if viewState === 'forbidden'}
		<p class="text-content-muted mt-2 text-sm">
			Workspace connect permission is required to read this agent's ports.
		</p>
	{:else if viewState === 'error'}
		<p class="text-content-muted mt-2 text-sm" role="alert">Ports unavailable: {failure}</p>
	{:else if viewState === 'no-data'}
		<p class="text-content-muted mt-2 text-sm">
			No report yet — this agent has not sent a listening-port scan (the scanner may be unsupported
			on this platform). That is no data, not a claim that nothing is listening.
		</p>
	{:else}
		{#if stale}
			<p class="text-content-muted mt-2 text-sm italic" role="status">
				Stale report: the agent stopped refreshing its scan, so this list may be out of date.
			</p>
		{/if}
		{#if ports.length === 0}
			<p class="text-content-muted mt-2 text-sm">No TCP listeners reported.</p>
		{:else}
			<ul class="mt-2 flex flex-wrap gap-1.5">
				{#each ports as port (port)}
					<li
						class="border-line bg-canvas text-content font-code rounded border px-2 py-0.5 text-xs"
						title="TCP only; forward with libredev port-forward"
					>
						{port}/tcp
					</li>
				{/each}
			</ul>
			<p class="text-content-faint font-code mt-2 text-xs">
				libredev port-forward {owner}/{workspace} --tcp LOCAL:{ports[0]}
			</p>
		{/if}
	{/if}
	<p class="text-content-faint mt-2 text-xs" data-ports-stream={streamStatus}>
		{streamLabel}
	</p>
</div>
