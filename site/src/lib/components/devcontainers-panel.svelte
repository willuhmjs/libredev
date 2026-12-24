<script lang="ts">
	import type { WorkspaceAgent, WorkspaceStatus } from '$lib/api/types.gen';
	import AgentDevcontainers from '$lib/components/agent-devcontainers.svelte';

	interface Props {
		owner: string;
		workspace: string;
		/** Workspace id; child port shares are keyed by id, not by name. */
		workspaceId: string;
		/** Every agent the latest build reported, children included. */
		agents: WorkspaceAgent[];
		workspaceStatus: WorkspaceStatus;
	}

	let { owner, workspace, workspaceId, agents, workspaceStatus }: Props = $props();

	// Spec 38 section 18: children are agent rows with `parent_id`, the web
	// client filters to roots by default, and the child panel reaches them
	// through the per-parent list endpoint instead of the agent list.
	const rootAgents = $derived(agents.filter((agent) => !agent.parent_id));
</script>

<p class="text-content-muted mt-2 text-sm">
	Child containers created from a devcontainer.json config inside a parent agent, when the latest
	build declares any. With none configured the list stays honestly empty; nothing here probes
	upstream.
</p>

{#each rootAgents as agent (agent.id)}
	<AgentDevcontainers
		{owner}
		{workspace}
		{workspaceId}
		{agent}
		{agents}
		{workspaceStatus}
	/>
{/each}
