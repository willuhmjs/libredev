<script lang="ts">
	import { useQueryClient } from '@tanstack/svelte-query';
	import { page } from '$app/stores';
	import type { Snippet } from 'svelte';
	import {
		followWorkspace,
		followWorkspaceAgentEvents,
		workspaceKeys,
	} from '$lib/api/queries/workspaces';
	import type { WorkspaceView } from '$lib/api/workspaces';
	import { followNotifications } from '$lib/api/queries/notification-follow';
	import type { User } from '$lib/api/types.gen';
	import AppShell from '$lib/components/app-shell.svelte';
	import RealtimeStatus from '$lib/components/realtime-status.svelte';
	import StepUpDialog from '$lib/components/step-up-dialog.svelte';
	import { parseWorkspaceSegment } from '$lib/urls';

	let { children: pageChildren }: { children: Snippet } = $props();

	// Terminal and app embed pages opt out of dashboard chrome with
	// `{ shell: 'bare' }` from their page load (spec 12 embed contract).
	const bare = $derived(($page.data as { shell?: string }).shell === 'bare');
	const me = $derived(($page.data as { me?: User | null }).me ?? null);

	// Connection state (spec 21 sections 2.2-2.4, lane R5.3-SITE): while a
	// workspace route is open, follow that workspace's event stream so its
	// status surfaces update by stream instead of waiting on polls. The
	// workspace id resolves through the shared cache from the page's own
	// by-name query, so no page code opts in. `openEventStream` feature-
	// detects unmounted routes and degrades to polling, making this a no-op
	// against servers that predate the realtime lane.
	const queryClient = useQueryClient();

	// The authenticated layout owns the only notification follower. Its cleanup
	// closes the stream on unmount; app-shell also stops it explicitly on logout.
	$effect(() => {
		if (!me) return;
		return followNotifications(queryClient);
	});

	const followAll = (target: string | null): void => {
		followWorkspace(target, queryClient);
		// Agent connection watch (lane: agent-connection-watch): per-agent
		// hello/heartbeat/close/lease-expiry frames invalidate the same
		// workspace cache; an unmounted route degrades to polling.
		followWorkspaceAgentEvents(target, queryClient);
	};
	$effect(() => {
		const [, ownerSegment, workspaceSegment] = $page.url.pathname.split('/');
		const followTarget = (): string | null => {
			if (!ownerSegment?.startsWith('@') || ownerSegment === '@me' || !workspaceSegment) {
				return null;
			}
			const owner = decodeURIComponent(ownerSegment.slice(1));
			const { name } = parseWorkspaceSegment(decodeURIComponent(workspaceSegment));
			if (!name) return null;
			const cached = queryClient.getQueryData<WorkspaceView>(workspaceKeys.byName(owner, name));
			return cached?.id ?? null;
		};
		followAll(followTarget());
		// Re-resolve once the page's own query lands in the cache.
		return queryClient.getQueryCache().subscribe(() => {
			followAll(followTarget());
		});
	});
</script>

{#if bare}
	{@render pageChildren()}
{:else}
	<AppShell>
		<div class="mb-3 flex justify-end">
			<RealtimeStatus />
		</div>
		{@render pageChildren()}
	</AppShell>
{/if}

<StepUpDialog email={me?.email ?? ''} />
