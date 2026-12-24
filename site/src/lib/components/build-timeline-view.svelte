<script lang="ts">
	import type { BuildTimings } from '$lib/api/build-timings';
	import {
		buildTimelineEntries,
		formatDuration,
		timelineBounds,
		timelinePosition,
	} from '$lib/build-timings';

	interface Props {
		timings: BuildTimings;
	}
	let { timings }: Props = $props();
	const entries = $derived(buildTimelineEntries(timings));
	const bounds = $derived(timelineBounds(entries));
	const totalDuration = $derived(bounds ? bounds.end.getTime() - bounds.start.getTime() : 0);
</script>

<section
	class="border-line bg-surface rounded-lg border p-4"
	aria-labelledby="build-timeline-title"
>
	<div class="flex flex-wrap items-center justify-between gap-2">
		<h2 id="build-timeline-title" class="text-content text-sm font-semibold">Build timeline</h2>
		{#if entries.length > 0}
			<span class="text-content-muted text-xs">Total {formatDuration(totalDuration)}</span>
		{/if}
	</div>

	{#if entries.length === 0}
		<p class="text-content-muted mt-3 text-sm">
			No timing data is available for this build yet. Failed builds may not have agent connection or
			script timings.
		</p>
	{:else}
		<ol class="mt-4 space-y-3" aria-label="Build timing entries">
			{#each entries as entry (entry.id)}
				<li data-kind={entry.kind} data-stage={entry.stage}>
					<div class="flex flex-wrap items-baseline justify-between gap-2 text-sm">
						<span class="text-content font-medium">
							{entry.label}
							<span class="text-content-faint font-code ml-2 text-xs">{entry.stage}</span>
						</span>
						<span class="text-content-muted text-xs">{formatDuration(entry.durationMs)}</span>
					</div>
					<div class="bg-canvas mt-1 h-2 overflow-hidden rounded-full" aria-hidden="true">
						<div
							class={entry.status && entry.status !== 'ok'
								? 'h-full rounded-full bg-[var(--ld-danger)]'
								: 'h-full rounded-full bg-[var(--ld-action)]'}
							style={`margin-left: ${bounds ? timelinePosition(entry, bounds).left : 0}%; width: ${bounds ? timelinePosition(entry, bounds).width : 0}%;`}
						></div>
					</div>
					<div class="text-content-faint mt-1 flex flex-wrap gap-x-3 gap-y-1 text-xs">
						<time datetime={entry.startedAt.toISOString()}>
							{entry.startedAt.toISOString()}
						</time>
						<time datetime={entry.endedAt.toISOString()}>{entry.endedAt.toISOString()}</time>
						{#if entry.status}
							<span
								class={entry.status === 'ok' ? 'text-content-muted' : 'text-[var(--ld-danger)]'}
							>
								{entry.status}{entry.exitCode === null || entry.exitCode === undefined
									? ''
									: ` (exit ${entry.exitCode})`}
							</span>
						{/if}
					</div>
				</li>
			{/each}
		</ol>
	{/if}
</section>
