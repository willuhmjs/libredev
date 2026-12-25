<script lang="ts">
	import { resolve } from '$app/paths';
	import { createQuery } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import {
		coordinatorEndpointLabel,
		type CoordinatorDebugSnapshot,
	} from '$lib/api/coordinator';
	import { coordinatorSnapshotQueryOptions } from '$lib/api/queries/coordinator';
	import Button from '$lib/components/ui/button.svelte';

	const coordinator = createQuery(() => coordinatorSnapshotQueryOptions());

	type CoordinatorErrorState = 'forbidden' | 'unavailable' | 'error';

	function getErrorState(error: unknown): CoordinatorErrorState {
		if (error instanceof ApiError) {
			if (error.status === 403) return 'forbidden';
			if (error.status === 503) return 'unavailable';
		}
		return 'error';
	}

	const errorState = $derived(getErrorState(coordinator.error));
	const errorStatus = $derived(
		coordinator.error instanceof ApiError ? coordinator.error.status : null
	);
	const snapshot = $derived(coordinator.data as CoordinatorDebugSnapshot | undefined);
	const empty = $derived(
		snapshot !== undefined && snapshot.nodes.length === 0 && snapshot.tunnels.length === 0
	);

	function refresh(): void {
		void coordinator.refetch();
	}
</script>

<div class="mb-6 flex flex-wrap items-start justify-between gap-4">
	<div>
		<a class="text-content-muted hover:text-content text-xs hover:underline" href={resolve('/(app)/monitoring')}>
			← Monitoring
		</a>
		<h1 class="text-content mt-1 text-lg font-semibold">Mesh coordinator</h1>
		<p class="text-content-muted mt-1 text-sm">
			Live peers, connection state, and authorized tunnel pairs from the current coordinator.
		</p>
	</div>
	<div class="flex items-center gap-3">
		<span class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs">read-only</span>
		<Button variant="outline" loading={coordinator.isFetching} onclick={refresh}>Refresh</Button>
	</div>
</div>

{#if coordinator.isPending}
	<section class="border-line bg-surface rounded-lg border p-6" role="status">
		<h2 class="text-content text-sm font-semibold">Loading mesh coordinator…</h2>
		<p class="text-content-muted mt-2 text-sm">Reading the current sanitized topology snapshot.</p>
	</section>
{:else if coordinator.isError}
	{#if errorState === 'forbidden'}
		<section class="border-line bg-surface rounded-lg border p-6" role="alert">
			<h2 class="text-content text-sm font-semibold">Coordinator access is forbidden</h2>
			<p class="text-content-muted mt-2 text-sm">
				Deployment read permission is required to inspect live mesh peers and authorized tunnels.
				Contact a deployment administrator if you expected access.
			</p>
		</section>
	{:else if errorState === 'unavailable'}
		<section class="border-line bg-surface rounded-lg border p-6" role="alert">
			<h2 class="text-content text-sm font-semibold">Mesh coordinator unavailable</h2>
			<p class="text-content-muted mt-2 text-sm">
				The mesh is disabled or its coordinator is not connected{errorStatus === null
					? ''
					: ` (HTTP ${errorStatus})`}. This is not an available empty mesh.
			</p>
		</section>
	{:else}
		<section class="border-line bg-surface rounded-lg border p-6" role="alert">
			<h2 class="text-content text-sm font-semibold">Could not load mesh coordinator</h2>
			<p class="text-content-muted mt-2 text-sm">
				The snapshot request failed{errorStatus === null ? '' : ` (HTTP ${errorStatus})`}. Try again later.
			</p>
		</section>
	{/if}
{:else if empty}
	<section class="border-line bg-surface rounded-lg border p-6" role="status">
		<h2 class="text-content text-sm font-semibold">No mesh peers or authorized tunnels</h2>
		<p class="text-content-muted mt-2 text-sm">
			The coordinator is available and currently tracks an empty mesh. This is different from a
			disabled or unavailable coordinator.
		</p>
	</section>
{:else if snapshot}
	<div class="space-y-6">
		<section aria-labelledby="coordinator-nodes-heading">
			<div class="mb-3 flex items-baseline justify-between gap-3">
				<h2 id="coordinator-nodes-heading" class="text-content text-sm font-semibold">Mesh nodes</h2>
				<span class="text-content-muted text-xs">{snapshot.nodes.length} tracked</span>
			</div>
			{#if snapshot.nodes.length > 0}
				<div class="border-line bg-surface overflow-x-auto rounded-lg border">
					<table class="w-full text-left text-sm">
						<caption class="sr-only">Live and lost mesh coordinator nodes</caption>
						<thead>
							<tr class="text-content-muted border-b border-line text-xs">
								<th class="px-4 py-2.5 font-medium">Node ID</th>
								<th class="px-4 py-2.5 font-medium">Status</th>
								<th class="px-4 py-2.5 font-medium">Sanitized endpoints</th>
							</tr>
						</thead>
						<tbody>
							{#each snapshot.nodes as node (node.node_id)}
								<tr class="border-line border-t align-top">
									<td class="font-code px-4 py-3 text-xs break-all">{node.node_id}</td>
									<td class="px-4 py-3" data-status={node.status}>{node.status}</td>
									<td class="px-4 py-3">
										{#if node.endpoints.length > 0}
											<ul class="space-y-1">
												{#each node.endpoints as endpoint, index (`${node.node_id}:endpoint:${index}`)}
													<li><code class="font-code text-xs break-all">{coordinatorEndpointLabel(endpoint)}</code></li>
												{/each}
											</ul>
										{:else}
											<span class="text-content-muted text-xs">No direct endpoints</span>
										{/if}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{:else}
				<p class="text-content-muted text-sm">No mesh nodes are currently tracked.</p>
			{/if}
		</section>

		<section aria-labelledby="coordinator-tunnels-heading">
			<div class="mb-3 flex items-baseline justify-between gap-3">
				<h2 id="coordinator-tunnels-heading" class="text-content text-sm font-semibold">
					Authorized tunnel pairs
				</h2>
				<span class="text-content-muted text-xs">{snapshot.tunnels.length} authorized</span>
			</div>
			{#if snapshot.tunnels.length > 0}
				<div class="border-line bg-surface overflow-x-auto rounded-lg border">
					<table class="w-full text-left text-sm">
						<caption class="sr-only">Authorized mesh source and destination node pairs</caption>
						<thead>
							<tr class="text-content-muted border-b border-line text-xs">
								<th class="px-4 py-2.5 font-medium">Source node ID</th>
								<th class="px-4 py-2.5 font-medium">Destination node ID</th>
							</tr>
						</thead>
						<tbody>
							{#each snapshot.tunnels as tunnel (`${tunnel.source_node_id}:${tunnel.destination_node_id}`)}
								<tr class="border-line border-t">
									<td class="font-code px-4 py-3 text-xs break-all">{tunnel.source_node_id}</td>
									<td class="font-code px-4 py-3 text-xs break-all">{tunnel.destination_node_id}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{:else}
				<p class="text-content-muted text-sm">No authorized tunnel pairs are currently tracked.</p>
			{/if}
		</section>
	</div>
{/if}

<p class="text-content-muted mt-6 text-xs">
	Authorized pairs describe coordination policy, not active byte flow. Endpoint userinfo, paths,
	queries, fragments, nonces, keys, tokens, and credentials are excluded from this view.
</p>
