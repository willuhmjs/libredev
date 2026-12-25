<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { tick } from 'svelte';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import {
		autostartPreflightQueryOptions,
		workspaceBuildMutationOptions,
		workspaceBuildsQueryOptions,
		workspaceByNameQueryOptions,
		deleteWorkspaceMutationOptions,
		setWorkspaceDormancyMutationOptions,
		setWorkspaceFavoriteMutationOptions,
		workspaceKeys,
	} from '$lib/api/queries/workspaces';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import DevcontainersPanel from '$lib/components/devcontainers-panel.svelte';
	import ExternalAgentInstall from '$lib/components/external-agent-install.svelte';
	import PortsPanel from '$lib/components/ports-panel.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import ExtendDeadlineDialog from '$lib/components/extend-deadline-dialog.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import StatusChip from '$lib/components/status-chip.svelte';
	import { resolveOwner } from '$lib/guard';
	import { reactiveQuery } from '$lib/query.svelte';
	import {
		errorPresentation,
		formatDurationMs,
		healthChipClass,
		isActiveBuildConflict,
		isTerminalTargetReady,
		isWorkspaceStatusActive,
		workspaceHealthView,
	} from '$lib/status';
	import { formatRelativeTime } from '$lib/time';
	import {
		appAuthRedirectHref,
		appEmbedHref,
		appOpenMode,
		buildHref,
		getAppHref,
		parseWorkspaceSegment,
		terminalHref,
		vscodeDesktopHref,
		type AppLinkOptions,
	} from '$lib/urls';
	import {
		agentIsLive,
		appHealthDotClass,
		appHealthView,
		appTileTitle,
		buildAppLinkOptions,
		groupAppTiles,
		type AppEntryPoints,
	} from '$lib/app-launch';
	import { mintAppHostToken } from '$lib/api/apps';
	import {
		deploymentConfigQueryOptions,
		regionsQueryOptions,
	} from '$lib/api/queries/meta';
	import { deploymentBrowserOnly } from '$lib/api/meta';
	import { withTemplateIdentity } from '$lib/template-identity';
	import { deleteConfirmationMatches } from '$lib/workspace-delete';
	import { externalAgentsFromResources } from '$lib/external-agent';
	import type { App, WorkspaceAgent } from '$lib/api/types.gen';

	const params = $derived($page.params);
	const owner = $derived(resolveOwner(params.owner, $page.data.me));
	const parsed = $derived(parseWorkspaceSegment(params.workspace ?? ''));
	const workspace = reactiveQuery(() => workspaceByNameQueryOptions(owner, parsed.name));
	const builds = reactiveQuery(() => workspaceBuildsQueryOptions(workspace.data?.id));
	const buildItems = $derived(builds.data ?? []);
	// Autostart pre-flight (read-only): the server predicts the next
	// automatic start's version choice and parameter-enforcement outcome with
	// the exact enqueue rules. Only the `always` policy is evaluated
	// server-side, so the request is only issued for workspaces that can
	// actually have an answer.
	const preflight = reactiveQuery(() =>
		autostartPreflightQueryOptions(
			workspace.data?.id,
			workspace.data?.automatic_updates === 'always'
		)
	);

	const queryClient = useQueryClient();
	const enqueue = createMutation(() => workspaceBuildMutationOptions(workspace.data?.id));
	const remove = createMutation(() => deleteWorkspaceMutationOptions());
	const favorite = createMutation(() => setWorkspaceFavoriteMutationOptions(workspace.data?.id));
	let favoriteFailure = $state<unknown>(null);
	const favoriteError = $derived(
		favoriteFailure instanceof Error
			? favoriteFailure.message
			: favoriteFailure
				? String(favoriteFailure)
				: null
	);
	const dormancy = createMutation(() => setWorkspaceDormancyMutationOptions(workspace.data?.id));
	let dormancyOpen = $state(false);
	let dormancyFailure = $state<unknown>(null);
	const dormancyError = $derived(
		dormancyFailure instanceof Error
			? dormancyFailure.message
			: dormancyFailure
				? String(dormancyFailure)
				: null
	);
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
	const deletionInProgress = $derived(
		Boolean(ws?.deleting_at && latestBuild?.transition === 'delete')
	);
	const dormancyTitle = $derived(
		ws?.dormant_at ? `Clear dormancy for ${ws.name}?` : `Mark ${ws?.name ?? 'workspace'} dormant?`
	);
	const dormancyDescription = $derived(
		ws?.dormant_at
			? `Clear dormancy for @${ws.owner.username}/${ws.name} without requiring a start build. Any dormancy auto-delete schedule is cleared.`
			: `Mark @${ws?.owner.username ?? ''}/${ws?.name ?? 'workspace'} dormant? A running workspace queues the scheduler's dormancy stop; this does not start it.`
	);
	const agents = $derived(
		(latestBuild?.resources ?? []).flatMap((resource) => resource.agents ?? [])
	);
	// External (physical-machine / VM) agents of the latest build; drives the
	// install panel, which the server-flagged `has_external_agent` gates.
	const externalAgents = $derived(externalAgentsFromResources(latestBuild?.resources));
	// Spec 38 section 18: children (devcontainer sub-agents) ride the agent
	// list as rows with parent_id; the summary filters to roots and the
	// containers panel reaches children through their own list endpoint.
	const rootAgents = $derived(agents.filter((agent) => !agent.parent_id));
	const terminalAgents = $derived(
		rootAgents.filter((agent) => isTerminalTargetReady(ws?.status, agent))
	);
	const primaryTerminalAgent = $derived(
		terminalAgents.length === 1 ? terminalAgents[0] : undefined
	);
	const canOpenTerminal = $derived(terminalAgents.length > 0);
	const desktopAgents = $derived(
		rootAgents.filter((agent) => agent.display_apps.includes('vscode'))
	);
	const resourcesServed = $derived(latestBuild ? latestBuild.resources !== undefined : false);
	const ttlLabel = $derived(formatDurationMs(ws?.ttl_ms));

	// App launch plumbing (spec 09): deployment entry points come from the
	// root region (wildcard zone + proxied path base), tokens are minted at
	// click time through the API's own hops, and every open respects the
	// declared `open_in` mode.
	const regions = reactiveQuery(() => regionsQueryOptions());
	// Secret-safe deployment projection; deployment-config read RBAC means
	// many viewers see an error here, which simply reads as "not browser
	// only" (absence is never treated as a restriction).
	const deploymentConfig = reactiveQuery(() => deploymentConfigQueryOptions());
	const browserOnlyDeployment = $derived(deploymentBrowserOnly(deploymentConfig.data));
	const appEntry = $derived((): AppEntryPoints => {
		const region = regions.data?.[0];
		return {
			wildcardHostname: (region?.wildcard_hostname ?? '').replace(/^\*\./, ''),
			pathAppUrl: region?.path_app_url ?? '',
			tokenHandlerAllowlist: region?.token_handler_allowlist ?? [],
		};
	});
	function appLinkOptions(app: App): AppLinkOptions {
		// Click-time token supply only exists for a host the grant can bind
		// to: external handler URLs pointing at a subdomain app's own proxy
		// host. host-token re-checks sharing plus the connect gate server-
		// side, and `url`-match discipline in getAppHref keeps the handler
		// honest about which app it is opening.
		return buildAppLinkOptions(app, appEntry(), async (host) => {
			return (await mintAppHostToken(host)).host_token;
		});
	}
	function appLaunchBlocked(app: App, agent: WorkspaceAgent): string | undefined {
		if (app.command && !isTerminalTargetReady(ws?.status, agent)) {
			return 'A running, connected agent is required';
		}
		if (!app.command && app.external && !app.url) return 'The app declares no external URL';
		if (app.subdomain && !appEntry().wildcardHostname) {
			return 'This deployment has no wildcard domain for subdomain apps';
		}
		if (app.subdomain && !app.subdomain_name) {
			return 'The server did not compute a subdomain name for this app';
		}
		if (!app.command && !app.external && !app.subdomain && /^\d+s?$/.test(app.slug)) {
			return 'Numeric port apps are only reachable through the wildcard domain';
		}
		return undefined;
	}
	async function openApp(app: App, agent: WorkspaceAgent): Promise<void> {
		if (!ws || appLaunchBlocked(app, agent)) return;
		const ref = { name: ws.name, owner: ws.owner };
		const mode = appOpenMode(app);
		try {
			if (mode === 'embed') {
				await goto(resolve(appEmbedHref(app, ref, agent.name)));
				return;
			}
			const target = await getAppHref(app, ref, agent.name, appLinkOptions(app));
			// Subdomain traffic opens through the API-origin auth-redirect
			// hop: the server mints a single-use, host-bound sign-in token
			// on this very click and the proxy lands the grant cookie.
			const { wildcardHostname } = appEntry();
			const proxied =
				!app.external && !app.command && app.subdomain && wildcardHostname && app.subdomain_name;
			const url = proxied
				? appAuthRedirectHref(`${app.subdomain_name}.${wildcardHostname}`, target)
				: target;
			if (mode === 'window') window.open(url, '_blank', 'noopener');
			else window.location.href = url;
		} catch (error) {
			actionFailure = error;
		}
	}

	// Health is a surface-only rollup over real projected agents; anything the
	// build has not projected reads `unknown`, never a fabricated "healthy".
	const health = $derived(workspaceHealthView(ws?.status, latestBuild));
	// Update story: the view compares the latest build's version against the
	// template's active version. The button is only offered when a start is
	// actually possible; a running workspace must be stopped first. The server
	// remains authoritative about both the active version's readiness and the
	// caller's Update grant.
	const outdated = $derived(Boolean(ws?.outdated && ws.template_active_version_id));
	const updateLocked = $derived(outdated && Boolean(ws?.lock_updates));
	// Older/internal responses may omit this projection; the server still
	// enforces the grant on every version-changing build.
	const updateAuthorized = $derived(ws?.can_update !== false);
	const updateNeedsStop = $derived(
		Boolean(ws && (ws.status === 'running' || isWorkspaceStatusActive(ws.status)))
	);

	const lastUsed = $derived(formatRelativeTime(ws?.last_used_at));
	const createdAt = $derived(formatRelativeTime(ws?.created_at));
	const dormantSince = $derived(formatRelativeTime(ws?.dormant_at));
	const nextStart = $derived(formatRelativeTime(ws?.next_start_at));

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

	// An outdated workspace updates by starting on the template's active
	// version — the same explicit pin path the server authorizes (and the
	// same one it refuses with 409 while updates are locked, which the UI
	// prevents offering).
	async function updateAndStart() {
		if (!ws?.template_active_version_id || updateLocked || !canUpdateNow) return;
		actionFailure = null;
		try {
			await enqueue.mutateAsync({
				transition: 'start',
				template_version_id: ws.template_active_version_id,
			});
			await refresh();
		} catch (error) {
			actionFailure = error;
		}
	}

	async function toggleFavorite() {
		if (!ws || ws.can_update === false) return;
		favoriteFailure = null;
		try {
			await favorite.mutateAsync(!ws.favorite);
			await refresh();
		} catch (error) {
			favoriteFailure = error;
		}
	}

	function openDormancyDialog() {
		if (!ws || ws.can_update === false || ws.is_prebuild || deletionInProgress) return;
		dormancyFailure = null;
		dormancyOpen = true;
	}

	async function confirmDormancy() {
		if (!ws || ws.can_update === false || ws.is_prebuild || deletionInProgress) return;
		dormancyFailure = null;
		try {
			await dormancy.mutateAsync(!ws.dormant_at);
			dormancyOpen = false;
			await refresh();
		} catch (error) {
			// Keep the confirmation open so a refusal is visible and retryable;
			// the workspace is not optimistically marked as changed.
			dormancyFailure = error;
		}
	}

	// Deletion enqueues an irreversible tear-down build, so one click never
	// mutates: a modal demands the exact workspace name first. The mutation's
	// pending state drives the confirm button spinner, and a refused delete
	// keeps the dialog open with the server's message instead of vanishing.
	let deleteOpen = $state(false);
	let deleteDialogUsed = $state(false);
	let deleteName = $state('');
	let deleteTrigger = $state<HTMLSpanElement | undefined>();
	let deleteConfirmField = $state<HTMLSpanElement | undefined>();
	const deleteConfirmed = $derived(deleteConfirmationMatches(deleteName, ws?.name));
	const deleteError = $derived(
		remove.error instanceof Error
			? remove.error.message
			: remove.error
				? String(remove.error)
				: null
	);

	async function openDeleteDialog() {
		deleteName = '';
		deleteDialogUsed = true;
		deleteOpen = true;
		// Wait for the dialog effect to call showModal() (which would
		// otherwise steal focus), then start the caller at the input.
		await tick();
		deleteConfirmField?.querySelector('input')?.focus();
	}

	// Every close path — cancel, Escape, backdrop — lands focus back on the
	// Delete trigger, unless the mutation succeeded and we navigated away.
	$effect(() => {
		if (deleteDialogUsed && !deleteOpen) {
			deleteTrigger?.querySelector('button')?.focus();
		}
	});

	async function confirmDelete() {
		if (!ws || !deleteConfirmationMatches(deleteName, ws.name)) return;
		actionFailure = null;
		try {
			await remove.mutateAsync({ workspaceId: ws.id });
			deleteOpen = false;
			await refresh();
			await goto(resolve('/(app)/workspaces'));
		} catch (error) {
			actionFailure = error;
		}
	}

	const busy = $derived(enqueue.isPending || remove.isPending || dormancy.isPending);
	const activeBuild = $derived(Boolean(ws && isWorkspaceStatusActive(ws.status)));
	const canUpdateNow = $derived(
		outdated &&
			updateAuthorized &&
			!updateLocked &&
			!busy &&
			!activeBuild &&
			ws?.status !== 'running' &&
			ws?.status !== 'starting'
	);

	// Autostart parameter-mismatch warning (server-predicted, see
	// getAutostartPreflight): the next automatic update re-collects parameter
	// values, and when the carried set cannot satisfy the target version the
	// enqueue refuses the start — so every scheduled autostart keeps failing
	// with the same validation error until someone performs a manual update
	// with the values. The prediction only exists for the `always` policy.
	const preflightData = $derived(preflight.data);
	const autostartWillFail = $derived(
		Boolean(preflightData?.applicable) && Boolean(preflightData?.parameter_mismatch)
	);
	const autostartBlocked = $derived(
		Boolean(preflightData?.applicable) &&
			!preflightData?.target_version_id &&
			Boolean(preflightData?.blocked_reason)
	);
	const missingParameterList = $derived((preflightData?.missing_parameters ?? []).join(', '));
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
				<h1 class="text-content flex items-center gap-2 text-lg font-semibold">
					<button
						type="button"
						class="text-content-faint hover:text-content rounded p-0.5 text-base leading-none transition-colors focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
						aria-pressed={ws.favorite}
						aria-label={ws.favorite ? `Unfavorite ${ws.name}` : `Favorite ${ws.name}`}
						disabled={favorite.isPending || ws.can_update === false}
						title={ws.can_update === false
							? 'You do not have permission to update this workspace'
							: ws.favorite
								? 'Remove from favorites'
								: 'Add to favorites'}
						onclick={() => void toggleFavorite()}
					>
						{ws.favorite ? '★' : '☆'}
					</button>
					@{ws.owner.username}<span class="text-content-faint">/</span>{ws.name}
				</h1>
				<p class="text-content-muted text-sm">
					Template
					<!-- eslint-disable-next-line svelte/no-navigation-without-resolve -- resolved path with identity query appended -->
					<a
						class="text-action hover:underline"
						href={withTemplateIdentity(
							resolve('/(app)/templates/[name]', { name: ws.template_name }),
							ws.organization_id,
							ws.template_id
						)}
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
					{@const live = agentIsLive(agent)}
					{@const visibleApps = (agent.apps ?? []).filter((app) => !app.hidden)}
					{#each groupAppTiles(visibleApps) as tileGroup (`${agent.id}:${tileGroup.group ?? ''}:${tileGroup.apps[0]?.id ?? ''}`)}
						{#if tileGroup.group}
							<span
								class="text-content-muted font-code text-xs tracking-wide uppercase"
								title={`App group: ${tileGroup.group}`}
							>
								{tileGroup.group}
							</span>
						{/if}
						{#each tileGroup.apps as app (app.id)}
							{@const blocked = appLaunchBlocked(app, agent)}
							<Button
								variant="outline"
								disabled={blocked !== undefined}
								title={blocked || appTileTitle(app, live) || undefined}
								onclick={() => void openApp(app, agent)}
							>
								<span
									class={`mr-1 inline-block h-2 w-2 rounded-full align-middle ${appHealthDotClass(appHealthView(app, live))}`}
									aria-hidden="true"
								></span>
								{app.display_name}
							</Button>
						{/each}
					{/each}
				{/each}
				<Button
					variant="outline"
					disabled={!canOpenTerminal}
					title={canOpenTerminal ? undefined : 'A running, connected agent is required'}
					onclick={() => {
						if (!canOpenTerminal) return;
						void goto(
							resolve(
								terminalHref({
									owner: ws.owner.username,
									workspace: ws.name,
									agent: primaryTerminalAgent?.name,
								})
							)
						);
					}}
				>
					Open terminal
				</Button>
				<Button
					variant="outline"
					disabled={busy || ws.is_prebuild || ws.can_update === false || deletionInProgress}
					title={ws.is_prebuild
						? 'Prebuilt pool members are managed by the prebuild reconciler'
						: deletionInProgress
							? 'Workspace deletion is already in progress'
							: ws.can_update === false
								? 'You do not have permission to update this workspace'
								: undefined}
					onclick={openDormancyDialog}
				>
					{ws.dormant_at ? 'Clear dormancy' : 'Mark dormant'}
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
				<span bind:this={deleteTrigger} class="contents">
					<Button
						variant="outline"
						disabled={busy || activeBuild}
						onclick={() => void openDeleteDialog()}
					>
						Delete
					</Button>
				</span>
			</div>
		</div>

		{#if desktopAgents.length > 0}
			<p class="text-content-muted -mt-2 mb-4 text-xs">
				{#if browserOnlyDeployment}
					This deployment is browser-only: desktop SSH transports
					(<code>libredev config-ssh</code>) are refused. Open workspace apps and the
					terminal from the dashboard.
				{:else}
					One-time desktop setup after <code>libredev login</code>:
					<code>libredev config-ssh</code>
				{/if}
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

		{#if favoriteError}
			<div class="mb-4 rounded-md border border-[var(--ld-danger)] p-3" role="alert">
				<p class="text-sm font-medium text-[var(--ld-danger)]">Favorite update failed</p>
				<p class="text-content-muted mt-1 text-sm">{favoriteError}</p>
			</div>
		{/if}

		{#if autostartWillFail}
			<div class="border-line bg-surface mb-4 rounded-md border p-3" role="alert">
				<p class="text-content text-sm font-medium">
					Automatic starts will fail until you update this workspace
				</p>
				<p class="text-content-muted mt-1 text-sm">
					The next automatic update moves this workspace to the template's active version, which
					re-collects parameter values — and the values this workspace carries cannot satisfy it
					{#if missingParameterList}
						(missing: {missingParameterList}).
					{:else}
						.
					{/if}
					Scheduled starts will keep failing with this validation error until the values are
					supplied through a manual update; the same check runs when a start is enqueued, so
					autostart cannot succeed on its own.
				</p>
				{#if !updateAuthorized}
					<p class="text-content-muted mt-1 text-sm">
						You do not have permission to update this workspace. Ask an administrator for the
						Update grant.
					</p>
				{:else if canUpdateNow}
					<div class="mt-2">
						<Button size="sm" loading={enqueue.isPending} onclick={() => void updateAndStart()}>
							Update and start
						</Button>
					</div>
				{:else}
					<p class="text-content-muted mt-1 text-sm">
						Stop the workspace to update it and supply the new parameter values.
					</p>
				{/if}
			</div>
		{:else if outdated}
			<div class="border-line bg-surface mb-4 rounded-md border p-3" role="status">
				<p class="text-content text-sm font-medium">Workspace is behind the template</p>
				<p class="text-content-muted mt-1 text-sm">
					The latest build ran on a template version older than the template's current active
					version.
					{#if updateLocked}
						Updates are locked for this workspace, so it stays on its current version until the lock
						is cleared.
					{:else if !updateAuthorized}
						You do not have permission to update this workspace. Ask an administrator for the Update
						grant.
					{:else if updateNeedsStop}
						Wait for the current build to finish (or stop the workspace) before updating; the start
						after the stop will use the active version when automatic updates are enabled and that
						version is ready.
					{:else}
						Update and start enqueues the active version explicitly. The server still checks the
						Update grant and refuses a version change while updates are locked.
					{/if}
				</p>
				{#if canUpdateNow}
					<div class="mt-2">
						<Button size="sm" loading={enqueue.isPending} onclick={() => void updateAndStart()}>
							Update and start
						</Button>
					</div>
				{/if}
			</div>
		{:else if autostartBlocked}
			<div class="border-line bg-surface mb-4 rounded-md border p-3" role="status">
				<p class="text-content text-sm font-medium">Automatic starts cannot pick a version</p>
				<p class="text-content-muted mt-1 text-sm">
					{preflightData?.blocked_reason ??
						"The template has no active version for the automatic update to ride."}
				</p>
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
					Dormant since
					{#if dormantSince}
						<time datetime={dormantSince.datetime} title={dormantSince.title}>
							{dormantSince.label}
						</time>
					{:else}
						<time datetime={ws.dormant_at}>{ws.dormant_at}</time>
					{/if}
				</p>
				<p class="text-content-muted mt-1 text-sm">
					Clear dormancy to return to the active lifecycle state without requiring a start build.
					{#if ws.deleting_at && latestBuild?.transition === 'delete'}
						Deletion is already in progress; dormancy controls are unavailable.
					{:else if ws.deleting_at}
						Automatic deletion is scheduled for
						<time datetime={ws.deleting_at}>{ws.deleting_at}</time>; clearing dormancy cancels that
						schedule.
					{/if}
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
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Health</dt>
						<dd>
							<span
								class="inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs {healthChipClass(
									health.state
								)}"
								title={health.reason}
							>
								<span class="size-1.5 rounded-full bg-current" aria-hidden="true"></span>
								{health.state}
							</span>
						</dd>
					</div>
					{#if latestBuild}
						<div class="flex justify-between gap-4">
							<dt class="text-content-muted">Latest job</dt>
							<dd class="ld-status--{latestBuild.job.status}">{latestBuild.job.status}</dd>
						</div>
					{/if}
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Last used</dt>
						<dd>
							{#if lastUsed}
								<time datetime={lastUsed.datetime} title={lastUsed.title}>
									{lastUsed.label}
								</time>
							{:else}
								{ws.last_used_at}
							{/if}
						</dd>
					</div>
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Created</dt>
						<dd>
							{#if createdAt}
								<time datetime={createdAt.datetime} title={createdAt.title}>
									{createdAt.label}
								</time>
							{:else}
								{ws.created_at}
							{/if}
						</dd>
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
						<dd>
							{#if nextStart}
								<time datetime={nextStart.datetime} title={nextStart.title}>
									{nextStart.label}
								</time>
							{:else}
								{ws.next_start_at ?? 'Not scheduled'}
							{/if}
						</dd>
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

				<h3 class="text-content mt-5 text-sm font-semibold">Autostop deadline</h3>
				<div class="mt-2 text-sm">
					<ExtendDeadlineDialog
						workspaceId={ws.id}
						deadline={latestBuild?.deadline ?? null}
						maxDeadline={latestBuild?.max_deadline ?? null}
					/>
				</div>

				<h3 class="text-content mt-5 text-sm font-semibold">Agents</h3>
				{#if rootAgents.length > 0}
					<ul class="mt-2 space-y-1 text-sm">
						{#each rootAgents as agent (agent.id)}
							<li class="flex items-center justify-between gap-2">
								<span>{agent.name}</span>
								<Button
									size="sm"
									variant="ghost"
									disabled={!isTerminalTargetReady(ws.status, agent)}
									title={isTerminalTargetReady(ws.status, agent)
										? undefined
										: 'This agent is not ready for a terminal'}
									onclick={() => {
										if (!isTerminalTargetReady(ws.status, agent)) return;
										void goto(
											resolve(
												terminalHref({
													owner: ws.owner.username,
													workspace: ws.name,
													agent: agent.name,
												})
											)
										);
									}}
								>
									terminal
								</Button>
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
				<DevcontainersPanel
					owner={ws.owner.username}
					workspace={ws.name}
					workspaceId={ws.id}
					{agents}
					workspaceStatus={ws.status}
				/>

				<h2 class="text-content mt-6 text-sm font-semibold">Ports</h2>
				<PortsPanel
					owner={ws.owner.username}
					workspace={ws.name}
					workspaceId={ws.id}
					templateId={ws.template_id}
					{agents}
				/>

				{#if latestBuild?.has_external_agent}
					<h2 class="text-content mt-6 text-sm font-semibold">External agent</h2>
					<ExternalAgentInstall workspaceId={ws.id} agents={externalAgents} />
				{/if}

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
								{@const buildTime = formatRelativeTime(build.created_at)}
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
									{#if buildTime}
										<time
											class="font-code text-content-faint text-xs"
											datetime={buildTime.datetime}
											title={buildTime.title}
										>
											{buildTime.label}
										</time>
									{:else}
										<time class="font-code text-content-faint text-xs" datetime={build.created_at}>
											{build.created_at}
										</time>
									{/if}
								</li>
							{/each}
						</ul>
					</QueryState>
				</div>
			</Card>
		</div>

		<Dialog bind:open={dormancyOpen} title={dormancyTitle} description={dormancyDescription}>
			{#if dormancyError}
				<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
					Dormancy update failed: {dormancyError}
				</p>
			{/if}
			<div class="mt-6 flex justify-end gap-2">
				<Button
					type="button"
					variant="outline"
					disabled={dormancy.isPending}
					onclick={() => (dormancyOpen = false)}
				>
					Cancel
				</Button>
				<Button type="button" loading={dormancy.isPending} onclick={() => void confirmDormancy()}>
					{ws.dormant_at ? 'Clear dormancy' : 'Mark dormant'}
				</Button>
			</div>
		</Dialog>

		<Dialog bind:open={deleteOpen} title={`Delete ${ws.name}?`}>
			<p>
				Deletion queues a build that tears
				<strong class="text-content">@{ws.owner.username}/{ws.name}</strong>
				and its resources down. This cannot be undone from here.
			</p>
			<form
				class="mt-4"
				onsubmit={(event) => {
					event.preventDefault();
					void confirmDelete();
				}}
			>
				<label class="flex flex-col gap-1.5">
					<span class="text-content-muted">
						Type the workspace name <code>{ws.name}</code> to confirm
					</span>
					<span bind:this={deleteConfirmField} class="contents">
						<Input
							bind:value={deleteName}
							autocomplete="off"
							autocapitalize="none"
							spellcheck="false"
							placeholder={ws.name}
							disabled={remove.isPending}
						/>
					</span>
				</label>
				{#if deleteError}
					<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
						Delete failed: {deleteError}
					</p>
				{/if}
				<div class="mt-6 flex justify-end gap-2">
					<Button
						type="button"
						variant="outline"
						disabled={remove.isPending}
						onclick={() => (deleteOpen = false)}
					>
						Cancel
					</Button>
					<Button
						type="submit"
						variant="destructive"
						loading={remove.isPending}
						disabled={!deleteConfirmed}
					>
						Delete workspace
					</Button>
				</div>
			</form>
		</Dialog>
	{/if}
</QueryState>
