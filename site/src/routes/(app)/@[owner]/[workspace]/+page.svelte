<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import {
		workspaceBuildMutationOptions,
		workspaceBuildsQueryOptions,
		workspaceByNameQueryOptions,
		deleteWorkspaceMutationOptions,
		workspaceKeys,
	} from '$lib/api/queries/workspaces';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import DevcontainersPanel from '$lib/components/devcontainers-panel.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import StatusChip from '$lib/components/status-chip.svelte';
	import { resolveOwner } from '$lib/guard';
	import { reactiveQuery } from '$lib/query.svelte';
	import {
		errorPresentation,
		formatDurationMs,
		isActiveBuildConflict,
		isWorkspaceStatusActive,
	} from '$lib/status';
	import {
		buildHref,
		getAppHref,
		parseWorkspaceSegment,
		terminalHref,
		vscodeDesktopHref,
	} from '$lib/urls';

	const params = $derived($page.params);
	const owner = $derived(resolveOwner(params.owner, $page.data.me));
	const parsed = $derived(parseWorkspaceSegment(params.workspace ?? ''));
	const workspace = reactiveQuery(() => workspaceByNameQueryOptions(owner, parsed.name));
	const builds = reactiveQuery(() => workspaceBuildsQueryOptions(workspace.data?.id));
	const buildItems = $derived(builds.data ?? []);

	const queryClient = useQueryClient();
	const enqueue = createMutation(() => workspaceBuildMutationOptions(workspace.data?.id));
	const remove = createMutation(() => deleteWorkspaceMutationOptions());
	let actionFailure = $state<unknown>(null);
	const actionError = $derived(
		actionFailure instanceof Error
			? actionFailure.message
			: actionFailure
				? String(actionFailure)
				: null
	);
	const conflict = $derived(isActiveBuildConflict(actionFailure));

	const ws = $derived(workspace.data);
	const latestBuild = $derived(ws?.latest_build);
	const agents = $derived(
		(latestBuild?.resources ?? []).flatMap((resource) => resource.agents ?? [])
	);
	// Spec 38 section 18: children (devcontainer sub-agents) ride the agent
	// list as rows with parent_id; the summary filters to roots and the
	// containers panel reaches children through their own list endpoint.
	const rootAgents = $derived(agents.filter((agent) => !agent.parent_id));
	const desktopAgents = $derived(
		rootAgents.filter((agent) => agent.display_apps.includes('vscode'))
	);
	const resourcesServed = $derived(latestBuild ? latestBuild.resources !== undefined : false);
	const ttlLabel = $derived(formatDurationMs(ws?.ttl_ms));

	const failure = $derived(errorPresentation(workspace.error, false));

	async function refresh() {
		await queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
	}

	async function act(transition: 'start' | 'stop') {
		actionFailure = null;
		try {
			await enqueue.mutateAsync({ transition });
			await refresh();
		} catch (error) {
			actionFailure = error;
		}
	}

	async function destroy() {
		if (!ws) return;
		actionFailure = null;
		try {
			await remove.mutateAsync({ workspaceId: ws.id });
			await refresh();
			await goto(resolve('/(app)/workspaces'));
		} catch (error) {
			actionFailure = error;
		}
	}

	const busy = $derived(enqueue.isPending || remove.isPending);
	const activeBuild = $derived(Boolean(ws && isWorkspaceStatusActive(ws.status)));
</script>

<QueryState
	pending={Boolean(owner && parsed.name) && workspace.isPending}
	error={workspace.error}
	hasData={Boolean(workspace.data)}
	notFound={!owner ||
		!parsed.name ||
		(!workspace.data && !workspace.isPending && !workspace.isError)}
	loadingText="Loading workspace…"
	errorTitle={failure.kind === 'unavailable'
		? 'Control plane not yet available'
		: 'Workspace unavailable'}
	errorDescription={failure.description}
	notFoundTitle="Workspace not found"
	notFoundDescription="It may have been deleted, belong to another owner, or the workspace API is not mounted yet."
	actionHref="/workspaces"
	actionLabel="Back to workspaces"
>
	{#if ws}
		<div class="mb-6 flex flex-wrap items-start justify-between gap-4">
			<div>
				<h1 class="text-content text-lg font-semibold">
					@{ws.owner.username}<span class="text-content-faint">/</span>{ws.name}
				</h1>
				<p class="text-content-muted text-sm">
					Template
					<a
						class="text-action hover:underline"
						href={resolve('/(app)/templates/[name]', { name: ws.template_name })}
					>
						{ws.template_name}
					</a>
					{#if latestBuild}
						· latest build
						<a
							class="text-action hover:underline"
							href={resolve(
								buildHref(
									{ owner: ws.owner.username, workspace: ws.name },
									latestBuild.build_number
								)
							)}
						>
							#{latestBuild.build_number}
						</a>
					{/if}
				</p>
			</div>
			<div class="flex flex-wrap items-center gap-2">
				{#each desktopAgents as agent (agent.id)}
					<Button
						variant="outline"
						onclick={() =>
							(window.location.href = vscodeDesktopHref({
								owner: ws.owner.username,
								workspace: ws.name,
								agent: rootAgents.length > 1 ? agent.name : undefined,
							}))}
					>
						VS Code Desktop
					</Button>
				{/each}
				{#each rootAgents as agent (agent.id)}
					{#each agent.apps.filter((app) => !app.hidden) as app (app.id)}
						{#await getAppHref(app, { name: ws.name, owner_name: ws.owner.username }, agent.name) then href}
							<Button variant="outline" onclick={() => (window.location.href = href)}>
								{app.display_name}
							</Button>
						{/await}
					{/each}
				{/each}
				<Button
					variant="outline"
					onclick={() =>
						void goto(resolve(terminalHref({ owner: ws.owner.username, workspace: ws.name })))}
				>
					Open terminal
				</Button>
				<Button
					variant="outline"
					disabled={busy || activeBuild || ws.status === 'running' || ws.status === 'starting'}
					onclick={() => void act('start')}
				>
					Start
				</Button>
				<Button
					variant="outline"
					disabled={busy || activeBuild || ws.status === 'stopped' || ws.status === 'deleted'}
					onclick={() => void act('stop')}
				>
					Stop
				</Button>
				<Button variant="outline" disabled={busy || activeBuild} onclick={() => void destroy()}>
					Delete
				</Button>
			</div>
		</div>

		{#if desktopAgents.length > 0}
			<p class="text-content-muted -mt-2 mb-4 text-xs">
				One-time desktop setup after <code>libredev login</code>:
				<code>libredev config-ssh</code>
			</p>
		{/if}

		{#if actionError}
			<div
				class="mb-4 rounded-md border border-[var(--ld-danger)] p-3"
				role="alert"
				aria-live="polite"
			>
				<p class="text-sm font-medium text-[var(--ld-danger)]">
					{conflict ? 'Action refused' : 'Action failed'}
				</p>
				<p class="text-content-muted mt-1 text-sm">{actionError}</p>
				{#if conflict}
					<p class="text-content-muted mt-1 text-xs">
						One build at a time per workspace (spec 05 active-build guard). Watch the latest build
						and retry once it terminalizes.
					</p>
				{/if}
			</div>
		{/if}

		{#if ws.is_prebuild}
			<div class="border-line bg-surface mb-4 rounded-md border p-3" role="status">
				<p class="text-content text-sm font-medium">Prebuilt pool member</p>
				<p class="text-content-muted mt-1 text-sm">
					This workspace is an unclaimed member of a template prebuild pool. It is kept warm by the
					prebuild reconciler, exempt from the lifecycle scheduler, and moves to whoever claims it.
				</p>
			</div>
		{:else if ws.dormant_at}
			<div class="border-line bg-surface mb-4 rounded-md border p-3" role="status">
				<p class="text-content text-sm font-medium">
					Dormant since <time datetime={ws.dormant_at}>{ws.dormant_at}</time>
				</p>
				<p class="text-content-muted mt-1 text-sm">
					Start the workspace to bring it back; the server clears dormancy in the same transaction
					as the start build.
				</p>
			</div>
		{:else if ws.deleting_at}
			<div class="border-line bg-surface mb-4 rounded-md border p-3" role="status">
				<p class="text-content text-sm font-medium">Deletion queued</p>
				<p class="text-content-muted mt-1 text-sm">
					A delete build is running; the workspace disappears once it succeeds.
				</p>
			</div>
		{/if}

		<div class="grid gap-6 lg:grid-cols-3">
			<Card class="p-5 lg:col-span-1">
				<h2 class="text-content text-sm font-semibold">Details</h2>
				<dl class="mt-3 space-y-2 text-sm">
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Status</dt>
						<dd><StatusChip status={ws.status} /></dd>
					</div>
					{#if latestBuild}
						<div class="flex justify-between gap-4">
							<dt class="text-content-muted">Latest job</dt>
							<dd class="ld-status--{latestBuild.job.status}">{latestBuild.job.status}</dd>
						</div>
					{/if}
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Last used</dt>
						<dd>{ws.last_used_at}</dd>
					</div>
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Created</dt>
						<dd>{ws.created_at}</dd>
					</div>
				</dl>

				<h3 class="text-content mt-5 text-sm font-semibold">Scheduling (read-only)</h3>
				<dl class="mt-2 space-y-2 text-sm">
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Autostart</dt>
						<dd class="font-code text-xs">{ws.autostart_schedule ?? 'Not scheduled'}</dd>
					</div>
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Next start</dt>
						<dd>{ws.next_start_at ?? 'Not scheduled'}</dd>
					</div>
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Auto-stop after</dt>
						<dd>{ttlLabel ?? 'Not configured'}</dd>
					</div>
				</dl>
				<p class="text-content-faint mt-2 text-xs">
					Schedule editing lands with the workspace scheduling endpoints; nothing here has been
					changed.
				</p>

				<h3 class="text-content mt-5 text-sm font-semibold">Agents</h3>
				{#if rootAgents.length > 0}
					<ul class="mt-2 space-y-1 text-sm">
						{#each rootAgents as agent (agent.id)}
							<li class="flex items-center justify-between gap-2">
								<span>{agent.name}</span>
								<a
									class="text-action hover:underline"
									href={resolve(
										terminalHref({
											owner: ws.owner.username,
											workspace: ws.name,
											agent: agent.name,
										})
									)}
								>
									terminal
								</a>
							</li>
						{/each}
					</ul>
				{:else if latestBuild && resourcesServed}
					<p class="text-content-muted mt-2 text-sm">No agents on the latest build.</p>
				{:else}
					<p class="text-content-muted mt-2 text-sm">
						Agent details arrive with the build resources endpoint, which is not served yet.
					</p>
				{/if}
			</Card>

			<Card class="p-5 lg:col-span-2">
				<h2 class="text-content text-sm font-semibold">Resources</h2>
				{#if latestBuild && resourcesServed}
					{#if (latestBuild.resources ?? []).length === 0}
						<p class="text-content-muted mt-2 text-sm">The latest build reported no resources.</p>
					{:else}
						<ul class="divide-line mt-2 divide-y text-sm">
							{#each latestBuild.resources ?? [] as resource (resource.id)}
								<li class="flex flex-wrap items-center justify-between gap-2 py-2">
									<span class="text-content font-medium">{resource.name}</span>
									<span class="font-code text-content-muted text-xs">{resource.kind}</span>
									<span class="text-content-faint text-xs">{resource.transition}</span>
								</li>
							{/each}
						</ul>
					{/if}
				{:else}
					<p class="text-content-muted mt-2 text-sm">
						Resource and agent projections are written by the build projector but served by a
						separate endpoint that is not mounted yet, so this table stays empty rather than
						fabricated.
					</p>
				{/if}

				<h2 class="text-content mt-6 text-sm font-semibold">Dev Containers</h2>
				<DevcontainersPanel owner={ws.owner.username} workspace={ws.name} {agents} />

				<h2 class="text-content mt-6 text-sm font-semibold">Builds</h2>
				<div class="mt-3">
					<QueryState
						pending={builds.isPending}
						error={builds.error}
						hasData={Boolean(builds.data)}
						empty={buildItems.length === 0}
						loadingText="Loading builds…"
						errorTitle="Build history unavailable"
						emptyTitle="No builds recorded yet"
					>
						<ul class="divide-line divide-y text-sm">
							{#each buildItems as build (build.id)}
								<li class="flex items-center justify-between gap-4 py-2">
									<a
										class="text-action hover:underline"
										href={resolve(
											buildHref(
												{ owner: ws.owner.username, workspace: ws.name },
												build.build_number
											)
										)}
									>
										Build #{build.build_number}
									</a>
									<span class="text-content-muted text-xs">{build.transition}</span>
									<StatusChip status={build.status} />
									<time class="font-code text-content-faint text-xs" datetime={build.created_at}>
										{build.created_at}
									</time>
								</li>
							{/each}
						</ul>
					</QueryState>
				</div>
			</Card>
		</div>
	{/if}
</QueryState>
