<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/stores';
	import { resolve } from '$app/paths';
	import { regionsQueryOptions } from '$lib/api/queries/meta';
	import { workspaceByNameQueryOptions } from '$lib/api/queries/workspaces';
	import Button from '$lib/components/ui/button.svelte';
	import WorkspaceAppManager from '$lib/components/workspace-app-manager.svelte';
	import { resolveOwner } from '$lib/guard';
	import { reactiveQuery } from '$lib/query.svelte';
	import {
		agentIsLive,
		appHealthView,
		resolveAppEmbedSrc,
		type AppHealthView,
	} from '$lib/app-launch';
	import { parseWorkspaceSegment } from '$lib/urls';

	// Slim-window embed (spec 09 link rules, spec 12 "/proxy not a route"):
	// this route owns only the chrome around the iframe. Loading, offline,
	// and error states are decided by the pure `resolveAppEmbedSrc` logic
	// (unit-tested in app-launch.test.ts); the iframe src is the API-origin
	// auth-redirect hop, which mints the single-use grant on first load.
	const params = $derived($page.params);
	const owner = $derived(resolveOwner(params.owner, $page.data.me));
	const parsed = $derived(parseWorkspaceSegment(params.workspace ?? ''));
	const slug = $derived(params.slug ?? '');

	const workspace = reactiveQuery(() => workspaceByNameQueryOptions(owner, parsed.name));
	const regions = reactiveQuery(() => regionsQueryOptions());
	const ws = $derived(workspace.data);
	const agents = $derived(
		(ws?.latest_build?.resources ?? []).flatMap((resource) => resource.agents ?? [])
	);
	// The `.{agent}` suffix pins the agent; without it the first root agent
	// answers, matching the deep-link grammar on the workspace page.
	const agent = $derived(
		parsed.agent
			? agents.find((candidate) => candidate.name === parsed.agent)
			: (agents.find((candidate) => !candidate.parent_id) ?? agents[0])
	);
	const app = $derived(agent?.apps?.find((candidate) => candidate.slug === slug));
	const live = $derived(agent ? agentIsLive(agent) : false);
	const health = $derived(app ? appHealthView(app, live) : undefined);
	const embed = $derived(
		ws && agent && app
			? resolveAppEmbedSrc(
					app,
					{
						wildcardHostname: regions.data?.[0]?.wildcard_hostname ?? '',
						pathAppUrl: regions.data?.[0]?.path_app_url ?? '',
					},
					{
						agentLive: live,
						owner,
						workspace: parsed.name,
						agent: agent.name,
						origin: browserOrigin(),
					}
				)
			: undefined
	);

	// The iframe reports load, not reachability: any completed navigation
	// (including error pages served by the proxy) clears the spinner. A
	// failed/never-finishing load stays in the loading state until retry.
	let managementOpen = $state(false);
	let frameLoaded = $state(false);
	let frameNonce = $state(0);
	let lastSrc: string | undefined;
	$effect(() => {
		const src = embed?.state === 'ready' ? embed.src : undefined;
		if (src !== lastSrc) {
			lastSrc = src;
			frameLoaded = false;
			frameNonce = 0;
		}
	});
	const frameSrc = $derived(
		embed?.state === 'ready'
			? frameNonce === 0
				? embed.src
				: `${embed.src}${embed.src.includes('?') ? '&' : '?'}retry=${frameNonce}`
			: undefined
	);

	function browserOrigin(): string {
		return typeof window === 'undefined' ? '' : window.location.origin;
	}

	function bannerFor(view: AppHealthView | undefined): string | undefined {
		switch (view) {
			case 'initializing':
				return 'The app reports it is still starting up — it may not answer yet.';
			case 'unhealthy':
				return 'The app reports it is unhealthy — the page may fail to load until it recovers.';
			default:
				return undefined;
		}
	}
	const banner = $derived(health ? bannerFor(health) : undefined);

	const notFound = $derived(
		!workspace.isPending &&
			(workspace.isError || (ws !== undefined && agent !== undefined && app === undefined))
	);
</script>

{#if managementOpen}
	{#if ws}
		{#key `${owner}/${parsed.name}/${agent?.id ?? ''}/${slug}`}
			<WorkspaceAppManager
				owner={owner}
				workspace={parsed.name}
				{agents}
				canUpdate={ws.can_update}
				templateId={ws.template_id}
				initialAgentId={agent?.id}
				initialSlug={slug}
				onBack={() => (managementOpen = false)}
			/>
		{/key}
	{:else if workspace.isPending}
		<div class="bg-canvas flex min-h-screen items-center justify-center" role="status">
			<p class="text-content-muted text-sm">Loading app management…</p>
		</div>
	{:else}
		<div class="bg-canvas flex min-h-screen items-center justify-center p-6" role="alert">
			<p class="text-content-muted max-w-md text-sm">
				App management is unavailable: {workspace.error?.message ?? 'Could not load this workspace.'}
			</p>
		</div>
	{/if}
{:else}
<div class="bg-canvas flex h-screen flex-col">
	<header
		class="border-line text-content-muted flex h-10 shrink-0 items-center justify-between gap-3 border-b px-4 text-xs"
	>
		<span class="font-code truncate">
			{owner}/{parsed.name}{parsed.agent ? `.${parsed.agent}` : ''}/apps/{slug}
		</span>
		<span class="flex items-center gap-3">
			{#if ws}
				<Button size="sm" variant="outline" onclick={() => (managementOpen = true)}>
					Manage apps
				</Button>
			{/if}
			{#if embed?.state === 'ready' && frameSrc}
				<!-- eslint-disable svelte/no-navigation-without-resolve -- external app URL, not a SvelteKit route -->
				<a class="hover:text-content" href={frameSrc} rel="noopener" target="_blank">
					open in new window
				</a>
			{/if}
			<a
				class="hover:text-content"
				href={resolve('/(app)/@[owner]/[workspace]', { owner, workspace: parsed.name })}
			>
				close
			</a>
		</span>
	</header>

	{#if banner}
		<div class="border-line text-content border-b px-4 py-2 text-xs">{banner}</div>
	{/if}

	{#if workspace.isPending || (regions.isPending && !regions.data)}
		<div class="flex flex-1 items-center justify-center">
			<p class="text-content-muted text-sm">Loading {slug}…</p>
		</div>
	{:else if notFound}
		<div class="flex flex-1 items-center justify-center p-6">
			<div class="border-line max-w-md rounded-lg border p-8 text-center">
				<p class="text-content text-sm font-medium">App not found</p>
				<p class="text-content-muted mt-1 text-sm">
					Workspace <code class="font-code text-xs">{parsed.name}</code> has no app
					<code class="font-code text-xs">{slug}</code> in its latest build.
				</p>
			</div>
		</div>
	{:else if embed?.state === 'offline'}
		<div class="flex flex-1 items-center justify-center p-6">
			<div class="border-line max-w-md rounded-lg border p-8 text-center">
				<p class="text-content text-sm font-medium">{slug} is offline</p>
				<p class="text-content-muted mt-1 text-sm">
					The agent hosting this app is not connected. Start the workspace (or wait for the agent to
					reconnect) and reload.
				</p>
				<Button
					class="mt-4"
					onclick={() =>
						void goto(resolve('/(app)/@[owner]/[workspace]', { owner, workspace: parsed.name }))}
				>
					Go to workspace
				</Button>
			</div>
		</div>
	{:else if embed?.state === 'unavailable'}
		<div class="flex flex-1 items-center justify-center p-6">
			<div class="border-line max-w-md rounded-lg border p-8 text-center">
				<p class="text-content text-sm font-medium">{slug} cannot be embedded</p>
				<p class="text-content-muted mt-1 text-sm">{embed.reason}</p>
			</div>
		</div>
	{:else if embed?.state === 'ready' && frameSrc}
		<div class="relative min-h-0 flex-1">
			{#if !frameLoaded}
				<div class="bg-canvas absolute inset-0 z-10 flex items-center justify-center">
					<div class="text-center">
						<p class="text-content-muted text-sm">Loading {slug}…</p>
						<button
							class="text-content-muted hover:text-content mt-3 text-xs underline"
							onclick={() => (frameNonce += 1)}
						>
							retry
						</button>
					</div>
				</div>
			{/if}
			<iframe
				src={frameSrc}
				title={`${slug} embedded app`}
				class="h-full w-full border-0"
				onload={() => (frameLoaded = true)}
			></iframe>
		</div>
	{:else}
		<div class="flex flex-1 items-center justify-center p-6">
			<div class="border-line max-w-md rounded-lg border p-8 text-center">
				<p class="text-content text-sm font-medium">Nothing to embed</p>
				<p class="text-content-muted mt-1 text-sm">
					This app is a command app and runs in the terminal instead.
				</p>
			</div>
		</div>
	{/if}
</div>
{/if}
