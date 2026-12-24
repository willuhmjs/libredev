<script lang="ts">
	import { getBuildTimings, type BuildTimings } from '$lib/api/build-timings';
	import { workspaceKeys } from '$lib/api/queries/workspaces';
	import BuildTimelineView from '$lib/components/build-timeline-view.svelte';
	import { reactiveQuery } from '$lib/query.svelte';

	interface Props {
		buildId: string;
	}
	let { buildId }: Props = $props();

	const emptyTimings: BuildTimings = {
		provisioner_timings: [],
		agent_script_timings: [],
		agent_connection_timings: [],
	};
	const timings = reactiveQuery(() => ({
		queryKey: [...workspaceKeys.all, 'build-timings', buildId],
		queryFn: () => getBuildTimings(buildId),
		enabled: Boolean(buildId),
		retry: 0,
	}));
</script>

{#if timings.isPending}
	<section class="border-line bg-surface rounded-lg border p-4" aria-label="Build timeline">
		<p class="text-content-muted text-sm" role="status">Loading build timings…</p>
	</section>
{:else if timings.error}
	<section class="border-line bg-surface rounded-lg border p-4" aria-label="Build timeline">
		<p class="text-sm text-[var(--ld-danger)]" role="alert">
			{timings.error instanceof Error ? timings.error.message : 'Could not load build timings.'}
		</p>
	</section>
{:else}
	<BuildTimelineView timings={timings.data ?? emptyTimings} />
{/if}
