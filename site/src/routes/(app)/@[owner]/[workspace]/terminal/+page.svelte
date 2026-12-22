<script lang="ts">
	import { afterNavigate, goto, replaceState } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { onMount } from 'svelte';
	import {
		CONTAINER_USER_PATTERN,
		TERMINAL_CONTAINER_PARAM,
		TERMINAL_CONTAINER_USER_PARAM,
	} from '$lib/api/devcontainers';
	import type { User } from '$lib/api/types.gen';
	import { workspaceByNameQueryOptions } from '$lib/api/queries/workspaces';
	import Button from '$lib/components/ui/button.svelte';
	import { resolveOwner } from '$lib/guard';
	import { Terminal, TerminalState, persistReconnectSession } from '$lib/terminal';
	import { reactiveQuery } from '$lib/query.svelte';
	import { parseWorkspaceSegment } from '$lib/urls';

	const ownerParam = $derived($page.params.owner ?? '');
	const workspaceParam = $derived($page.params.workspace ?? '');
	const me: User | null | undefined = $derived($page.data.me);
	const owner = $derived(resolveOwner(ownerParam, me));
	const parsed = $derived(parseWorkspaceSegment(workspaceParam));
	const workspace = reactiveQuery(() => workspaceByNameQueryOptions(owner, parsed.name));
	const agents = $derived(
		($workspace.data?.latest_build?.resources ?? []).flatMap((resource) => resource.agents ?? [])
	);
	// BuildView.resources is optional on the delivered wire DTO; absence means
	// the agent inventory is not served, not that the workspace has no agents.
	const resourcesServed = $derived(
		$workspace.data?.latest_build ? $workspace.data.latest_build.resources !== undefined : false
	);
	const selectedAgent = $derived.by(() => {
		if (parsed.agent) return agents.find((agent) => agent.name === parsed.agent);
		return agents.length === 1 ? agents[0] : undefined;
	});
	const shellParam = $derived($page.url.searchParams.get('shell'));
	const appParam = $derived($page.url.searchParams.get('app'));
	const shell = $derived(shellParam || undefined);
	const app = $derived(appParam || undefined);
	// DC-TERM selectors (spec 38 section 10): `container` names a child of the
	// addressed parent agent, resolved server-side; unset means the plain
	// agent terminal and adds nothing to the socket URL.
	const containerParam = $derived($page.url.searchParams.get(TERMINAL_CONTAINER_PARAM));
	const containerUserParam = $derived($page.url.searchParams.get(TERMINAL_CONTAINER_USER_PARAM));
	const container = $derived(containerParam || undefined);
	const containerUser = $derived(containerUserParam || undefined);
	const selectedApp = $derived(
		app && selectedAgent
			? selectedAgent.apps.find((candidate) => candidate.slug === app && candidate.command)
			: undefined
	);
	const launchError = $derived.by(() => {
		if ($page.url.searchParams.has('command')) {
			return 'Arbitrary command URLs are not supported. Use an allowed shell or a trusted app.';
		}
		if (shellParam !== null && !shellParam) return 'The shell selector cannot be empty.';
		if (appParam !== null && !appParam) return 'The app selector cannot be empty.';
		if (shellParam !== null && appParam !== null)
			return 'Choose either a shell or an app, not both.';
		if (containerParam !== null && !containerParam) {
			return 'The container selector cannot be empty.';
		}
		if (containerUserParam !== null && !containerUserParam) {
			return 'The container user cannot be empty.';
		}
		if (containerUserParam !== null && !CONTAINER_USER_PATTERN.test(containerUserParam)) {
			return 'The container user must match [a-z0-9._-]{1,32}.';
		}
		if (app && selectedAgent && !selectedApp) {
			return `The trusted terminal app "${app}" is not available on this agent.`;
		}
		return null;
	});

	let session = $state<string | null>(null);
	let exitedTerminalKey = $state<string | null>(null);
	let exitCode = $state<number | null>(null);
	const terminalKey = $derived(
		`${selectedAgent?.id ?? ''}:${session ?? ''}:${shell ?? ''}:${app ?? ''}:${container ?? ''}:${containerUser ?? ''}`
	);

	onMount(() => {
		session = persistReconnectSession($page.url, deferSessionUrl);
	});

	/**
	 * First-paint session URL writes race SvelteKit's router
	 * initialization: `replaceState` throws before it (dev builds) and
	 * silently installs history state the router is about to write
	 * itself (prod). The in-memory session is authoritative and the
	 * terminal works without the URL copy; the copy is best-effort
	 * reconnect bookkeeping, so merge it into the live URL only after
	 * the first navigation completion proves the router is up, retrying
	 * on later macrotasks until one lands.
	 */
	function deferSessionUrl(next: globalThis.URL): void {
		const sessionId = next.searchParams.get('session');
		if (!sessionId) return;
		let routerReady = false;
		afterNavigate(({ type }) => {
			if (type === 'enter') routerReady = true;
		});
		const write = (attempts: number): void => {
			const target = new globalThis.URL($page.url);
			// Navigated away, or the parameter is already persisted.
			if (
				!target.pathname.endsWith('/terminal') ||
				target.searchParams.get('session') === sessionId
			)
				return;
			if (!routerReady) {
				if (attempts > 0) setTimeout(() => write(attempts - 1), 50);
				return;
			}
			target.searchParams.set('session', sessionId);
			try {
				replaceUrl(target);
			} catch (error) {
				if (attempts > 0) setTimeout(() => write(attempts - 1), 50);
				else console.warn('terminal session URL was not persisted', error);
			}
		};
		setTimeout(() => write(100), 0);
	}

	function terminalRoute(url: globalThis.URL): `/(app)/@[owner]/[workspace]/terminal?${string}` {
		return `/(app)/@[owner]/[workspace]/terminal?${url.searchParams.toString()}${url.hash}`;
	}

	function replaceUrl(next: globalThis.URL): void {
		replaceState(
			resolve(terminalRoute(next), {
				owner: ownerParam,
				workspace: workspaceParam,
			}),
			$page.state
		);
	}

	function startNewSession(): void {
		const next = new globalThis.URL($page.url);
		next.searchParams.delete('session');
		session = persistReconnectSession(next, replaceUrl);
		exitCode = null;
		exitedTerminalKey = null;
	}
</script>

<div class="flex h-dvh flex-col bg-[var(--ld-term-bg)] text-[var(--ld-term-fg)]">
	<div
		class="border-line flex min-h-10 flex-wrap items-center justify-between gap-2 border-b px-4 py-2 text-xs"
	>
		<span class="font-code">@{ownerParam}/{workspaceParam}</span>
		<a
			class="opacity-70 hover:opacity-100"
			href={resolve('/(app)/@[owner]/[workspace]', {
				owner: ownerParam,
				workspace: parsed.name,
			})}
		>
			Close
		</a>
	</div>

	<div class="flex min-h-0 flex-1 flex-col">
		{#if launchError}
			<TerminalState title="Invalid terminal URL" description={launchError}>
				<Button
					variant="outline"
					onclick={() =>
						goto(
							resolve('/(app)/@[owner]/[workspace]', {
								owner: ownerParam,
								workspace: parsed.name,
							})
						)}
				>
					Back to workspace
				</Button>
			</TerminalState>
		{:else if !session || ($workspace.isPending && !$workspace.data)}
			<p class="flex flex-1 items-center justify-center p-6 text-sm opacity-70" role="status">
				Loading terminal…
			</p>
		{:else if $workspace.data}
			{@const ws = $workspace.data}
			{#if $workspace.isError}
				<p class="border-line border-b px-4 py-2 text-xs text-[var(--ld-term-red)]" role="alert">
					Could not refresh workspace details. Showing cached data.
				</p>
			{/if}
			{#if agents.length === 0 && !resourcesServed}
				<TerminalState
					title="Agent inventory not served yet"
					description="The delivered workspace view does not embed build resources or agents yet, so the terminal cannot list an agent to connect to. No connection was attempted."
				/>
			{:else if agents.length === 0}
				<TerminalState
					title="No terminal agent"
					description="This workspace has no agent available for a terminal connection."
				/>
			{:else if parsed.agent && !selectedAgent}
				<TerminalState
					title="Agent not found"
					description={`Agent "${parsed.agent}" is not available on this workspace.`}
				/>
			{:else if !parsed.agent && agents.length > 1}
				<TerminalState
					title="Choose an agent"
					description="This workspace has multiple agents. Select one to open its terminal."
				>
					{#each agents as agent (agent.id)}
						<Button
							variant="outline"
							onclick={() =>
								goto(
									resolve(terminalRoute($page.url), {
										owner: ws.owner.username,
										workspace: `${ws.name}.${agent.name}`,
									})
								)}
						>
							{agent.name}
						</Button>
					{/each}
				</TerminalState>
			{:else if selectedAgent && exitedTerminalKey === terminalKey}
				<TerminalState
					title="Terminal process exited"
					description={`Exit code ${exitCode ?? 'unknown'}. Start a new session to open a fresh PTY.`}
				>
					<Button onclick={startNewSession}>Start new session</Button>
					<Button
						variant="outline"
						onclick={() =>
							goto(
								resolve('/(app)/@[owner]/[workspace]', {
									owner: ws.owner.username,
									workspace: ws.name,
								})
							)}
					>
						Back to workspace
					</Button>
				</TerminalState>
			{:else if selectedAgent}
				{#key terminalKey}
					<Terminal
						agentId={selectedAgent.id}
						{session}
						{shell}
						{app}
						{container}
						{containerUser}
						onExit={(code) => {
							exitCode = code;
							exitedTerminalKey = terminalKey;
						}}
					/>
				{/key}
			{/if}
		{:else if $workspace.isError}
			<TerminalState
				title="Workspace not found"
				description={$workspace.error?.message ??
					'It may have been deleted, or you may not have access to it.'}
			>
				<Button variant="outline" onclick={() => goto(resolve('/(app)/workspaces'))}>
					Back to workspaces
				</Button>
			</TerminalState>
		{/if}
	</div>
</div>
