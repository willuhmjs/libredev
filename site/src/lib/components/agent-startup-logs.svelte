<script lang="ts">
	// Startup/shutdown script output for one agent (spec 07 log shipping,
	// surfaced by `GET /agents/{id}/startup-logs`). Collapsed by default;
	// the first expand fetches, `Update` resumes from the last seen row id
	// so long-running startup scripts stream incrementally.
	//
	// The server redacts secret-looking assignments before the response is
	// built, and the rows are UNLOGGED best-effort output: the empty state
	// explains a server restart rather than pretending data exists.
	import { fetchAgentStartupLogs, type AgentStartupLog } from '$lib/api/agent-logs';
	import { ApiError } from '$lib/api/client';

	type Props = { agentId: string; agentName: string };
	let { agentId, agentName }: Props = $props();

	let open = $state(false);
	let logs = $state<AgentStartupLog[]>([]);
	let loading = $state(false);
	let error = $state<string | null>(null);
	let loadedOnce = $state(false);

	const lastId = $derived(logs.length > 0 ? logs[logs.length - 1].id : undefined);

	async function toggle() {
		open = !open;
		if (open && !loadedOnce && !loading) await load();
	}

	async function load() {
		loading = true;
		error = null;
		try {
			const page = await fetchAgentStartupLogs(agentId, { after: lastId });
			logs = [...logs, ...page];
			loadedOnce = true;
		} catch (err) {
			error =
				err instanceof ApiError
					? err.message
					: 'Could not reach the server; the logs stay on disk until it answers.';
		} finally {
			loading = false;
		}
	}
</script>

<div class="mt-1">
	<button
		type="button"
		class="text-content-muted hover:text-content text-xs underline-offset-2 hover:underline"
		onclick={toggle}
		aria-expanded={open}
	>
		{open ? 'Hide' : 'Show'} startup logs for {agentName}
	</button>

	{#if open}
		<div class="mt-2">
			{#if loading && logs.length === 0}
				<p class="text-content-muted text-xs" role="status">Loading startup logs…</p>
			{:else if error && logs.length === 0}
				<p class="text-content-muted text-xs" role="alert">
					{error}
					<button type="button" class="underline" onclick={() => void load()}>Retry</button>
				</p>
			{:else}
				{#if logs.length === 0}
					<p class="text-content-muted text-xs">
						No startup output yet. Script logs are best-effort: right after a server restart this
						can legitimately be empty until the agent ships again.
					</p>
				{:else}
					<pre
						class="bg-surface border-line text-content font-code max-h-64 overflow-auto rounded border p-2 text-xs">{logs
							.map((log) => `[${log.level}] ${log.output}`)
							.join('\n')}</pre>
				{/if}
				{#if error}
					<p class="text-content-muted mt-1 text-xs" role="alert">{error}</p>
				{/if}
				<button
					type="button"
					class="text-content-muted hover:text-content mt-1 text-xs underline-offset-2 hover:underline disabled:opacity-50"
					onclick={() => void load()}
					disabled={loading}
				>
					{loading ? 'Updating…' : 'Update'}
				</button>
			{/if}
		</div>
	{/if}
</div>
