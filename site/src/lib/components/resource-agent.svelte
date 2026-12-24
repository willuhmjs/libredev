<script lang="ts">
	import type { WorkspaceAgent } from '$lib/api/types.gen';
	import {
		fetchAgentResourceStats,
		type AgentResourceStats
	} from '$lib/api/agent-resource-stats';
	import { ApiError } from '$lib/api/client';

	let { agent }: { agent: WorkspaceAgent } = $props();

	// Resource usage rides the authorized agent-detail read (workspace
	// `read` RBAC server-side). Fetch once per agent id; manual Refresh
	// re-reads. Depend on the id string, not the agent object, so parent
	// re-renders never re-trigger the request storm.
	const agentId = $derived(agent.id);

	let stats = $state<AgentResourceStats | null>(null);
	let loading = $state(false);
	let attempted = $state(false);
	let error = $state<string | null>(null);
	let forbidden = $state(false);

	async function load() {
		loading = true;
		error = null;
		forbidden = false;
		try {
			stats = await fetchAgentResourceStats(agentId);
		} catch (err) {
			stats = null;
			if (err instanceof ApiError && err.status === 403) {
				forbidden = true;
			} else {
				error =
					err instanceof ApiError
						? err.message
						: 'Could not reach the server; usage stays unstated until it answers.';
			}
		} finally {
			loading = false;
			attempted = true;
		}
	}

	$effect(() => {
		// Re-read when the viewed agent changes; never poll on a timer.
		agentId;
		void load();
	});

	const current = $derived(stats?.current ?? null);

	/** One honest branch label for the whole usage panel (tests + a11y). */
	const usageState = $derived(
		loading && !attempted
			? 'loading'
			: forbidden
				? 'forbidden'
				: error
					? 'error'
					: !attempted
						? 'loading'
						: stats === null
							? 'no-capability'
							: current === null
								? 'no-data'
								: 'current'
	);

	function formatCpu(percent: number): string {
		return `${percent.toFixed(1)}%`;
	}

	function formatMemory(bytes: number): string {
		if (bytes >= 1024 ** 3) return `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
		if (bytes >= 1024 ** 2) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
		return `${bytes} B`;
	}

	function relativeAge(iso: string): string | null {
		const at = Date.parse(iso);
		if (Number.isNaN(at)) return null;
		const seconds = Math.max(0, Math.round((Date.now() - at) / 1000));
		if (seconds < 60) return `${seconds}s ago`;
		if (seconds < 3600) return `${Math.round(seconds / 60)}m ago`;
		return `${Math.round(seconds / 3600)}h ago`;
	}

	function sampleTime(iso: string): string {
		const at = Date.parse(iso);
		if (Number.isNaN(at)) return iso;
		return new Date(at).toLocaleTimeString([], {
			hour: '2-digit',
			minute: '2-digit',
			second: '2-digit'
		});
	}

	function retentionLabel(secs: number): string {
		if (secs % 3600 === 0) return `${secs / 3600} h`;
		if (secs % 60 === 0) return `${secs / 60} min`;
		return `${secs} s`;
	}
</script>

<article class="border-line rounded-md border p-3" data-agent-id={agent.id}>
	<div class="flex flex-wrap items-center justify-between gap-2">
		<h4 class="text-content text-sm font-medium">Agent: {agent.name}</h4>
		<span class="text-content-faint font-code text-xs">{agent.id}</span>
	</div>
	<dl class="mt-2 grid gap-2 text-xs sm:grid-cols-2">
		<div>
			<dt class="text-content-muted">Architecture / OS</dt>
			<dd>{agent.architecture} / {agent.operating_system}</dd>
		</div>
		<div>
			<dt class="text-content-muted">Declared state</dt>
			<dd>{agent.lifecycle_state} / {agent.status}</dd>
		</div>
	</dl>

	<section class="mt-3" aria-labelledby="agent-usage-{agentId}">
		<div class="flex flex-wrap items-center justify-between gap-2">
			<h5
				id="agent-usage-{agentId}"
				class="text-content-muted text-xs font-semibold tracking-wide uppercase"
			>
				Resource usage
			</h5>
			{#if attempted && !forbidden}
				<button
					type="button"
					class="text-content-muted hover:text-content text-xs underline-offset-2 hover:underline disabled:opacity-50"
					onclick={() => void load()}
					disabled={loading}
				>
					{loading ? 'Refreshing…' : 'Refresh'}
				</button>
			{/if}
		</div>

		<div data-usage-state={usageState}>
			{#if usageState === 'loading'}
				<p class="text-content-muted mt-1 text-xs" role="status">Loading resource usage…</p>
			{:else if usageState === 'forbidden'}
				<p class="text-content-muted mt-1 text-xs">
					Workspace read permission is required to view this agent's resource usage.
				</p>
			{:else if usageState === 'error'}
				<p class="text-content-muted mt-1 text-xs" role="alert">
					{error}
					<button type="button" class="underline" onclick={() => void load()}>Retry</button>
				</p>
			{:else if usageState === 'no-capability'}
				<p class="text-content-muted mt-1 text-xs">
					This server does not report agent CPU/memory usage yet — that is no data, not zero
					usage.
				</p>
			{:else if usageState === 'no-data'}
				<p class="text-content-muted mt-1 text-xs">
					No resource samples stored yet — the agent has not sent a stats report (or all samples
					aged out of the retention window). That is no data, not zero usage.
				</p>
			{:else if usageState === 'current' && current}
				<dl class="mt-1 grid gap-2 text-xs sm:grid-cols-2">
					<div>
						<dt class="text-content-muted">CPU now</dt>
						<dd class="flex items-center gap-2">
							<meter
								data-cpu-meter
								class="h-2 w-24"
								min="0"
								max="100"
								value={Math.min(Math.max(current.cpu_percent, 0), 100)}
								aria-label="CPU usage for agent {agent.name}"
								aria-valuetext="{formatCpu(current.cpu_percent)} of total CPU"
							></meter>
							<span class="font-code" data-usage-cpu={current.cpu_percent}>
								{formatCpu(current.cpu_percent)}
							</span>
						</dd>
					</div>
					<div>
						<dt class="text-content-muted">Memory in use now</dt>
						<dd class="font-code" data-usage-memory={current.memory_bytes}>
							{formatMemory(current.memory_bytes)}
						</dd>
					</div>
					<div class="sm:col-span-2">
						<dt class="text-content-muted">Sampled</dt>
						<dd>
							{relativeAge(current.collected_at) ?? current.collected_at}
							<span class="text-content-faint">
								· server-retained for {retentionLabel(stats?.retention_secs ?? 0)}
							</span>
						</dd>
					</div>
				</dl>

				{#if stats && stats.recent.length > 1}
					<details class="mt-2 text-xs">
						<summary class="text-action cursor-pointer">
							Recent history ({stats.recent.length} samples)
						</summary>
						<ul class="mt-1 space-y-0.5" aria-label="Recent resource usage history for agent {agent.name}">
							{#each stats.recent as sample, index (`${sample.collected_at}-${index}`)}
								<li class="text-content-muted flex flex-wrap gap-x-3 font-code" data-history-sample>
									<span>{sampleTime(sample.collected_at)}</span>
									<span>CPU {formatCpu(sample.cpu_percent)}</span>
									<span>Mem {formatMemory(sample.memory_bytes)}</span>
								</li>
							{/each}
						</ul>
						<p class="text-content-faint mt-1 text-xs">
							Bounded recent view; the full stored history spans the {retentionLabel(
								stats.retention_secs
							)} retention window.
						</p>
					</details>
				{/if}
			{/if}
		</div>
	</section>

	{#if agent.instance_id}
		<p class="text-content-muted mt-2 text-xs">Instance: {agent.instance_id}</p>
	{/if}
	{#if Object.keys(agent.environment_variables).length > 0}
		<details class="mt-3 text-xs">
			<summary class="text-action cursor-pointer">Environment variables</summary>
			<dl class="mt-2 space-y-1">
				{#each Object.entries(agent.environment_variables) as [key, value] (key)}
					<div class="flex justify-between gap-3">
						<dt class="font-code">{key}</dt>
						<dd class="text-content-muted font-code">{value || 'empty'}</dd>
					</div>
				{/each}
			</dl>
		</details>
	{/if}
	{#if agent.display_apps.length > 0}
		<p class="text-content-muted mt-3 text-xs">
			Built-in apps: {agent.display_apps.join(', ')}
		</p>
	{/if}
	{#if agent.apps.length > 0}
		<div class="mt-3">
			<h5 class="text-content-muted text-xs font-semibold tracking-wide uppercase">Apps</h5>
			<ul class="mt-2 space-y-2">
				{#each agent.apps as app (app.id)}
					<li class="bg-canvas rounded-md p-2" data-app-slug={app.slug}>
						<div class="flex flex-wrap items-center justify-between gap-2">
							<span class="text-sm font-medium">{app.display_name}</span>
							<code class="text-content-faint text-xs">{app.slug}</code>
						</div>
						{#if app.url || app.command}
							<p class="text-content-muted font-code mt-1 text-xs break-all">
								{app.url ?? app.command}
							</p>
						{/if}
						<p class="text-content-muted mt-1 text-xs">
							Health: {app.health} · Sharing: {app.sharing_level}
						</p>
						{#if app.tooltip}
							<p class="text-content-muted mt-1 text-xs">{app.tooltip}</p>
						{/if}
					</li>
				{/each}
			</ul>
		</div>
	{/if}
	{#if agent.scripts.length > 0}
		<div class="mt-3">
			<h5 class="text-content-muted text-xs font-semibold tracking-wide uppercase">Scripts</h5>
			<ul class="mt-2 space-y-1 text-xs">
				{#each agent.scripts as script (script.id)}
					<li>
						<span>{script.display_name}</span>
						<span class="text-content-faint">
							{script.run_on_start ? 'on start' : ''}{script.run_on_start && script.run_on_stop
								? ' / '
								: ''}{script.run_on_stop ? 'on stop' : ''}
						</span>
					</li>
				{/each}
			</ul>
		</div>
	{/if}
</article>
