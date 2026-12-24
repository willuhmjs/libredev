<script lang="ts">
	import { useQueryClient } from '@tanstack/svelte-query';
	import Button from '$lib/components/ui/button.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import {
		fleetBuildUpdatesStatus,
		fleetWatchPermissionQueryOptions,
		followFleetBuildUpdates,
		subscribeFleetBuildRows,
		type FleetBuildRow,
	} from '$lib/api/queries/fleet';
	import { invalidateWorkspaceQueries, workspacesQueryOptions } from '$lib/api/queries/workspaces';
	import { reactiveQuery } from '$lib/query.svelte';

	// Fleet build monitor (the `admin/fleet-build-updates` lane). The
	// permission check is the necessary gate (type-set workspace/read);
	// the stream is the authority: the route answers the stricter
	// site-scope-only question, so an organization-only admin passes the
	// check yet the stream stays `polling` (its 403 is a stop, not a
	// retry), and the page says so honestly instead of faking a feed.
	// Every frame is a DB-refetched build projection (spec 21 section 2.1
	// rule 1): the table is replace-by-build-id over the frame feed, and
	// each frame additionally invalidates the shared workspace cache.
	const queryClient = useQueryClient();

	const permission = reactiveQuery(() => fleetWatchPermissionQueryOptions());
	const workspaces = reactiveQuery(() =>
		workspacesQueryOptions(),
		/* baseline row set; frames carry the fresher facts */
	);

	const allowed = $derived(permission.data?.allowed === true);
	const denied = $derived(permission.data?.allowed === false);
	// Permission granted but the stream never opened: either the route is
	// unmounted (feature-detected to `polling`) or the account lacks the
	// deployment-wide (site-scope) workspace read the route requires.
	const streamUnconfirmed = $derived(allowed && builds.length === 0 && streamStatus !== 'live');

	let builds = $state<FleetBuildRow[]>([]);
	let streamStatus = $state(fleetBuildUpdatesStatus());

	$effect(() => {
		const granted = allowed;
		followFleetBuildUpdates(queryClient, granted);
		const unsubscribe = subscribeFleetBuildRows((rows) => {
			builds = rows;
		});
		streamStatus = fleetBuildUpdatesStatus();
		const timer = setInterval(() => {
			streamStatus = fleetBuildUpdatesStatus();
		}, 2000);
		return () => {
			unsubscribe();
			clearInterval(timer);
			followFleetBuildUpdates(queryClient, false);
		};
	});

	function refresh(): void {
		void invalidateWorkspaceQueries(queryClient);
		void workspaces.refetch();
	}

	const thClass = 'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<div class="mb-6 flex flex-wrap items-start justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Fleet build updates</h1>
		<p class="text-content-muted text-sm">
			Deployment-wide build transitions, streamed from the global build-update lane and
			refetched server-side per build.
		</p>
	</div>
	<div class="flex items-center gap-3">
		<span class="text-content-muted text-xs" data-testid="fleet-stream-status"
			>stream: {streamStatus}</span
		>
		<Button variant="outline" onclick={refresh}>Refresh</Button>
	</div>
</div>

{#if denied}
	<section class="border-line bg-surface rounded-lg border p-6" data-testid="fleet-denied">
		<h2 class="text-content text-sm font-semibold">Deployment-wide read required</h2>
		<p class="text-content-muted mt-2 text-sm">
			Fleet monitoring needs the site-scope workspace read grant. Organization administrators
			and workspace members can watch each workspace’s own event stream instead.
		</p>
	</section>
{:else}
	{#if streamUnconfirmed && !permission.isPending}
		<p class="text-content-muted mb-4 text-xs" role="status" data-testid="fleet-stream-note">
			The fleet stream has not opened: the route may not be mounted on this server, or this
			account may hold organization-only (not deployment-wide) workspace read. The view updates
			only from delivered frames.
		</p>
	{/if}
	<QueryState
		pending={permission.isPending}
		error={permission.error ?? workspaces.error}
		hasData
		empty={builds.length === 0}
		loadingText="Loading fleet build monitor…"
		emptyTitle="No build updates yet"
		emptyDescription="Frames arrive as fleet workspaces start, stop, or delete builds. The stream only replays builds touched after it opened; use Refresh for the workspace baseline."
		onRetry={refresh}
	>
		<Table>
			<caption class="sr-only">Fleet build updates</caption>
			<thead>
				<tr>
					<th class={thClass}>Updated</th>
					<th class={thClass}>Workspace</th>
					<th class={thClass}>Build</th>
					<th class={thClass}>Transition</th>
					<th class={thClass}>Job status</th>
				</tr>
			</thead>
			<tbody>
				{#each builds as row (row.buildId)}
					<tr>
						<td class={`${tdClass} font-code text-xs whitespace-nowrap`}>
							<time datetime={row.updatedAt}>{row.updatedAt}</time>
						</td>
						<td class={`${tdClass} font-medium`}>{row.workspaceName}</td>
						<td class={`${tdClass} font-code text-xs`}>#{row.buildNumber}</td>
						<td class={`${tdClass} text-xs`}>{row.transition}</td>
						<td class={`${tdClass} text-xs`}>{row.jobStatus}</td>
					</tr>
				{/each}
			</tbody>
		</Table>
	</QueryState>
{/if}
