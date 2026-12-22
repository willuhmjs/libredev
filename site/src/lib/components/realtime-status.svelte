<script lang="ts">
	import { readable } from 'svelte/store';
	import { aggregateRealtimeStatus, subscribeRealtime, type StreamStatus } from '$lib/api/stream';
	import { followedWorkspaceId, workspaceFollowStatus } from '$lib/api/queries/workspaces';
	import { cn } from '$lib/utils';

	// Honest realtime indicator (lane R5.3-SITE): Live while an event
	// stream delivers, Reconnecting while a dropped stream backs off, and
	// Polling whenever REST refetch intervals are the freshest source (the
	// server has no realtime routes yet, the caps refuse us, or auth failed).
	// Same chip vocabulary as the shell's connectivity chip, so no new
	// visual language is introduced.
	//
	// The chip's title scopes it to workspace event delivery, so while a
	// workspace stream is followed it reports THAT stream: an unrelated live
	// stream (a devcontainer watch, say) may not mask a workspace that
	// degraded to polling. Away from any followed workspace the aggregate
	// roll-up remains honest. Reading the follow id from the registry (not
	// component props) keeps state writes out of the follow path, where a
	// query-cache notification could feed a render loop.
	//
	// The status rides a svelte/store rather than a $state version counter
	// bumped inside the publish fan-out: `publishRealtime` fires
	// synchronously from other components' effects (the follow/release
	// effects open streams inline), and a synchronous $state write from
	// inside another component's effect flush ping-pongs until Svelte aborts
	// with effect_update_depth_exceeded. Store subscribers are queued
	// outside that flush, so the chip re-renders without re-entering it.
	const status = readable<StreamStatus>(aggregateRealtimeStatus(), (set) =>
		subscribeRealtime(() => {
			const followed = followedWorkspaceId();
			set(followed ? workspaceFollowStatus(followed) : aggregateRealtimeStatus());
		})
	);
	const current = $derived($status);

	const LABELS: Record<StreamStatus, string> = {
		idle: 'Polling',
		live: 'Live',
		reconnecting: 'Reconnecting',
		polling: 'Polling',
	};
</script>

<span
	class={cn(
		'border-line inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs',
		current === 'live' && 'ld-status--running',
		current === 'reconnecting' && 'ld-status--starting',
		(current === 'polling' || current === 'idle') && 'text-content-muted'
	)}
	role="status"
	title="Workspace event stream delivery"
>
	<span class="size-1.5 rounded-full bg-current" aria-hidden="true"></span>
	<span class="hidden sm:inline">{LABELS[current]}</span>
</span>
