<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { tick } from 'svelte';
	import {
		previousWorkspaceBuildQueryOptions,
		workspaceBuildByNumQueryOptions,
		workspaceByNameQueryOptions,
		workspaceKeys,
	} from '$lib/api/queries/workspaces';
	import { cancelBuild, streamBuildLogs, type JobLog } from '$lib/api/builds';
	import { useQueryClient } from '@tanstack/svelte-query';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import AgentStartupLogs from '$lib/components/agent-startup-logs.svelte';
	import BuildTimeline from '$lib/components/build-timeline.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { goto } from '$app/navigation';
	import { resolveOwner } from '$lib/guard';
	import { reactiveQuery } from '$lib/query.svelte';
	import { isControlPlaneUnavailable, isJobTerminal } from '$lib/status';
	import { buildHref, parseWorkspaceSegment, workspaceHref } from '$lib/urls';

	const queryClient = useQueryClient();
	const params = $derived($page.params);
	const owner = $derived(resolveOwner(params.owner, $page.data.me));
	const parsed = $derived(parseWorkspaceSegment(params.workspace ?? ''));
	const buildNum = $derived(Number(params.num ?? ''));
	const validBuildNum = $derived(Number.isInteger(buildNum) && buildNum > 0);
	const workspace = reactiveQuery(() => workspaceByNameQueryOptions(owner, parsed.name));
	const build = reactiveQuery(() => workspaceBuildByNumQueryOptions(workspace.data?.id, buildNum));
	const previous = reactiveQuery(() =>
		previousWorkspaceBuildQueryOptions(workspace.data?.id, buildNum)
	);
	const notFoundHref = $derived.by(() => {
		const ws = workspace.data;
		if (!ws) return '/workspaces';
		const ref = { owner: ws.owner.username, workspace: ws.name };
		return previous.data ? buildHref(ref, previous.data.build_number) : workspaceHref(ref);
	});
	const notFoundLabel = $derived.by(() => {
		if (previous.data) return `Previous build #${previous.data.build_number}`;
		return workspace.data ? 'Back to workspace' : 'Back to workspaces';
	});

	// Live log tail: SSE pump on the delivered /builds/{id}/logs route. The
	// server drains the stored logs, keeps streaming while the job is active,
	// and closes with the documented final `terminal` event, so the same code
	// path covers running and completed builds.
	let logs = $state<JobLog[]>([]);
	let streamStatus = $state<'idle' | 'streaming' | 'done' | 'error' | 'unavailable'>('idle');
	let streamError = $state<string | null>(null);
	let terminalStatus = $state<string | null>(null);
	let canceling = $state(false);
	let cancelError = $state<string | null>(null);
	let logPane = $state<HTMLElement | null>(null);
	let lastLogId = 0;
	const streamBuildId = $derived(build.data?.id);

	$effect(() => {
		const buildId = streamBuildId;
		logs = [];
		lastLogId = 0;
		streamStatus = 'idle';
		streamError = null;
		terminalStatus = null;
		if (!buildId) return;
		streamStatus = 'streaming';
		const handle = streamBuildLogs(
			buildId,
			{
				onLog(log) {
					// Reconnects resume after the last delivered id; keep this guard
					// so a retry can never duplicate a keyed log row.
					if (log.id <= lastLogId) return;
					lastLogId = log.id;
					logs.push(log);
					streamError = null;
				},
				onTerminal(status) {
					terminalStatus = status;
					streamError = null;
					streamStatus = 'done';
					void queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
				},
				onReconnect(_error, cursor) {
					streamError = `Connection interrupted; resuming after log ${cursor}…`;
				},
				onError(error) {
					streamError = error instanceof Error ? error.message : 'Log stream failed.';
					streamStatus = isControlPlaneUnavailable(error, false) ? 'unavailable' : 'error';
				},
			},
			{ reconnect: true, after: lastLogId }
		);
		return () => handle.close();
	});

	$effect(() => {
		const count = logs.length;
		if (count > 0) void tick().then(() => logPane?.scrollTo(0, logPane.scrollHeight));
	});

	async function cancelActiveBuild(buildId: string) {
		canceling = true;
		cancelError = null;
		try {
			await cancelBuild(buildId);
			await queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
		} catch (error) {
			cancelError = error instanceof Error ? error.message : 'Could not cancel this build.';
		} finally {
			canceling = false;
		}
	}

	const levelColor: Record<string, string> = {
		warn: 'text-[var(--ld-warning)]',
		error: 'text-[var(--ld-danger)]',
	};
	const jobStatus = $derived(build.data?.job.status ?? '');
	const resources = $derived(build.data?.resources ?? null);
</script>

<QueryState
	pending={Boolean(owner && parsed.name) && workspace.isPending}
	error={workspace.error}
	hasData={Boolean(workspace.data)}
	notFound={!owner ||
		!parsed.name ||
		(!workspace.data && !workspace.isPending && !workspace.isError)}
	loadingText="Loading workspace…"
	errorTitle="Workspace unavailable"
	notFoundTitle="Workspace not found"
	actionHref="/workspaces"
	actionLabel="Back to workspaces"
>
	{#if workspace.data}
		{@const ws = workspace.data}
		<QueryState
			pending={validBuildNum && build.isPending}
			error={build.error ?? previous.error}
			hasData={Boolean(build.data)}
			notFound={!validBuildNum || (!build.data && !build.isPending && !build.isError)}
			loadingText="Loading build…"
			errorTitle={build.error ? 'Build unavailable' : 'Previous build unavailable'}
			notFoundTitle="Build not found"
			notFoundDescription={`Build #${params.num ?? ''} does not exist on this workspace.`}
			actionHref={notFoundHref}
			actionLabel={notFoundLabel}
		>
			{#if build.data}
				{@const b = build.data}
				<div class="mb-6 flex flex-wrap items-start justify-between gap-4">
					<div>
						<p class="text-content-muted text-sm">
							<a
								class="text-action hover:underline"
								href={resolve(workspaceHref({ owner: ws.owner.username, workspace: ws.name }))}
							>
								@{ws.owner.username}/{ws.name}
							</a>
						</p>
						<h1 class="text-content mt-1 text-lg font-semibold">Build #{b.build_number}</h1>
						<p class="font-code text-content-faint mt-1 text-xs">id {b.id}</p>
						<div class="mt-2 flex gap-3 text-sm">
							<span class="ld-status--{b.status}">{b.status}</span>
							<span class="ld-status--{b.job.status}">job {b.job.status}</span>
							{#if b.template_version_name}
								<span class="text-content-muted">version {b.template_version_name}</span>
							{/if}
						</div>
					</div>
					<div class="flex flex-wrap gap-2">
						{#if b.job.status === 'pending' || b.job.status === 'running'}
							<Button
								variant="destructive"
								loading={canceling}
								onclick={() => void cancelActiveBuild(b.id)}
							>
								Cancel build
							</Button>
						{/if}
						{#if previous.data}
							{@const previousBuild = previous.data}
							<Button
								variant="outline"
								onclick={() =>
									void goto(
										resolve(
											buildHref(
												{ owner: ws.owner.username, workspace: ws.name },
												previousBuild.build_number
											)
										)
									)}
							>
								Previous build #{previousBuild.build_number}
							</Button>
						{/if}
					</div>
				</div>
				{#if cancelError}
					<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">{cancelError}</p>
				{/if}

				<div class="mb-6">
					<BuildTimeline buildId={b.id} />
				</div>

				<Card class="mb-6 p-5">
					<div class="flex items-center justify-between gap-3">
						<h2 class="text-content text-sm font-semibold">Provisioner logs</h2>
						<span class="text-content-faint text-xs" role="status">
							{#if streamStatus === 'streaming' && !isJobTerminal(jobStatus)}
								{streamError ? 'reconnecting' : 'streaming'}
							{:else if streamStatus === 'done'}
								stream complete ({terminalStatus ?? 'unknown'})
							{:else if streamStatus === 'unavailable'}
								stream not available yet
							{:else if streamStatus === 'error'}
								stream interrupted
							{:else}
								idle
							{/if}
						</span>
					</div>
					{#if streamStatus === 'unavailable'}
						<p class="text-content-muted mt-2 text-sm" role="alert">
							The build logs API is not serving yet ({streamError ??
								'control plane not available'}). No log output is fabricated.
						</p>
					{:else if logs.length === 0 && streamStatus !== 'error'}
						<p class="text-content-muted mt-2 text-sm">
							{streamStatus === 'streaming'
								? 'Waiting for provisioner output…'
								: 'This build produced no provisioner log lines.'}
						</p>
					{:else}
						<pre
							bind:this={logPane}
							class="font-code border-line bg-canvas mt-3 max-h-96 overflow-auto rounded-md border p-3 text-xs leading-5 whitespace-pre-wrap">{#each logs as log (log.id)}<span
									class={levelColor[log.level] ?? ''}>{log.output}</span
								>{/each}</pre>
					{/if}
					{#if streamStatus === 'streaming' && streamError}
						<p class="text-content-muted mt-2 text-sm" role="status">{streamError}</p>
					{/if}
					{#if streamStatus === 'error'}
						<p class="text-content-muted mt-2 text-sm" role="alert">
							Log stream interrupted: {streamError ?? 'unknown error'}.
						</p>
					{/if}
				</Card>

				<Card class="mb-6 p-5">
					<h2 class="text-content text-sm font-semibold">Resources</h2>
					{#if resources}
						{#if resources.length === 0}
							<p class="text-content-muted mt-2 text-sm">
								This build returned an empty resource list.
							</p>
						{:else}
							<ul class="divide-line mt-3 divide-y text-sm">
								{#each resources as resource (resource.id)}
									<li class="py-3">
										<div class="flex flex-wrap items-center justify-between gap-2">
											<span class="text-content font-medium">{resource.name}</span>
											<span class="font-code text-content-muted text-xs">{resource.kind}</span>
											<span class="text-content-faint text-xs">{resource.transition}</span>
										</div>
										{#if (resource.agents ?? []).length > 0}
											<ul class="mt-1 space-y-1">
												{#each resource.agents ?? [] as agent (agent.id)}
													<li>
														<p class="text-content-muted text-xs">Agent: {agent.name}</p>
														<AgentStartupLogs agentId={agent.id} agentName={agent.name} />
													</li>
												{/each}
											</ul>
										{/if}
									</li>
								{/each}
							</ul>
						{/if}
					{:else}
						<p class="text-content-muted mt-2 text-sm">
							No resources have been projected for this build yet.
						</p>
					{/if}
				</Card>

				<Card class="p-5">
					<h2 class="text-content text-sm font-semibold">Provisioner job</h2>
					<dl class="mt-3 space-y-2 text-sm">
						<div class="flex justify-between gap-4">
							<dt class="text-content-muted">Job status</dt>
							<dd class="ld-status--{b.job.status}">{b.job.status}</dd>
						</div>
						<div class="flex justify-between gap-4">
							<dt class="text-content-muted">Reason</dt>
							<dd>{b.reason}</dd>
						</div>
						<div class="flex justify-between gap-4">
							<dt class="text-content-muted">Initiator</dt>
							<dd
								class="font-code max-w-64 truncate text-xs"
								title="User id; the display join is deferred server-side"
							>
								{b.initiator_id}
							</dd>
						</div>
						<div class="flex justify-between gap-4">
							<dt class="text-content-muted">Transition</dt>
							<dd>{b.transition}</dd>
						</div>
						<div class="flex justify-between gap-4">
							<dt class="text-content-muted">Created</dt>
							<dd>{b.created_at}</dd>
						</div>
						{#if b.job.started_at}
							<div class="flex justify-between gap-4">
								<dt class="text-content-muted">Started</dt>
								<dd>{b.job.started_at}</dd>
							</div>
						{/if}
						{#if b.job.completed_at}
							<div class="flex justify-between gap-4">
								<dt class="text-content-muted">Completed</dt>
								<dd>{b.job.completed_at}</dd>
							</div>
						{/if}
					</dl>
					{#if b.job.error}
						<div class="mt-4 rounded-md border border-[var(--ld-danger)] p-3" role="alert">
							<h3 class="text-sm font-medium text-[var(--ld-danger)]">Job error</h3>
							{#if b.job.error_code}
								<p class="font-code text-content-muted mt-1 text-xs">{b.job.error_code}</p>
							{/if}
							<pre class="text-content mt-2 text-sm whitespace-pre-wrap">{b.job.error}</pre>
						</div>
					{:else}
						<p class="text-content-muted mt-4 text-sm">
							{b.job.status === 'succeeded'
								? 'The provisioner job completed successfully.'
								: `The provisioner job is ${b.job.status}.`}
						</p>
					{/if}
				</Card>
			{/if}
		</QueryState>
	{/if}
</QueryState>
