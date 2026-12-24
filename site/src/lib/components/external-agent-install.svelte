<!--
External-agent install panel (workspace page). Lists the external
(physical-machine / VM) agents projected on the latest build and renders
the copyable install surface for one of them:

  * the install command from `GET /workspaces/{id}/external-agent/{name}/
    credentials` for the agent's declared platform, re-rendered client-side
    for other selections via `$lib/external-agent`;
  * token-free fetch commands for the public init script and agent binary.

The credential request is connect-gated server-side, and access refusals —
invisible workspace, no external agent, unknown name, or missing connect
permission — answer the same fixed 404. Authorized identity configuration
errors are shown separately. Identity commands are token-free and preserve the
provider declared by Terraform.

The token is secret material: it renders masked until revealed, appears
only in the copyable install command, and never reaches a URL, a log line,
or an error message.
-->
<script lang="ts">
	import { externalAgentCredentialsQueryOptions } from '$lib/api/queries/external-agents';
	import { ApiError } from '$lib/api/client';
	import Button from '$lib/components/ui/button.svelte';
	import {
		binaryDownloadCommand,
		credentialsFailureHint,
		EXTERNAL_AGENT_ARCH_VALUES,
		EXTERNAL_AGENT_IDENTITY_PROVIDERS,
		EXTERNAL_AGENT_OS_VALUES,
		identityInstallCommand,
		initScriptFetchCommand,
		initScriptUrl,
		installCommand,
		isExternalAgentIdentityProvider,
		isServedPlatform,
		maskedInstallCommand,
		type ExternalAgentArch,
		type ExternalAgentDescriptor,
		type ExternalAgentOs,
	} from '$lib/external-agent';
	import { reactiveQuery } from '$lib/query.svelte';
	import { toast } from '$lib/toast';

	interface Props {
		/** Workspace row id; the credential route is workspace-scoped. */
		workspaceId: string;
		/** External agents of the latest build (already filtered). */
		agents: ExternalAgentDescriptor[];
		/** Start with the credential request armed (used by embeds and tests). */
		initiallyRequested?: boolean;
	}

	let { workspaceId, agents, initiallyRequested = false }: Props = $props();

	let selectedName = $state<string | null>(null);
	// Platform pick defaults to the selected agent's declaration; an explicit
	// override sticks until the user switches agents (then it re-seeds).
	let osOverride = $state<ExternalAgentOs | null>(null);
	let archOverride = $state<ExternalAgentArch | null>(null);
	// This is intentionally an initial-only embed/test option, so the local
	// snapshot of the prop is the point; the suppression below stays.
	// svelte-ignore state_referenced_locally
	let requested = $state(initiallyRequested);
	let reveal = $state(false);
	let copiedKey = $state<string | null>(null);

	const agent = $derived(agents.find((candidate) => candidate.name === selectedName) ?? agents[0]);
	const os = $derived<ExternalAgentOs>(osOverride ?? agent?.operatingSystem ?? 'linux');
	const arch = $derived<ExternalAgentArch>(archOverride ?? agent?.architecture ?? 'amd64');
	// Selections outside the served provider matrix render no command.
	const served = $derived(isServedPlatform(os, arch));
	const credentials = reactiveQuery(() =>
		externalAgentCredentialsQueryOptions(workspaceId, agent?.name, requested)
	);
	const token = $derived(credentials.data?.agent_token ?? '');
	const identityProvider = $derived(credentials.data?.identity_provider);

	// Keep the picker honest when the agent list changes underneath (a new
	// build projects different agents): fall back to the first row. The
	// credential query re-arms by key whenever the picked agent changes —
	// a 404 for one agent is not a 404 for the next.
	$effect(() => {
		const name = agent?.name;
		if (name && name !== selectedName) selectedName = name;
	});

	function selectedCommand(): string {
		if (!served || !agent || (!token && !isExternalAgentIdentityProvider(identityProvider))) {
			return '';
		}
		if (os === agent.operatingSystem && arch === agent.architecture && credentials.data) {
			return credentials.data.command;
		}
		if (token) return installCommand({ os, arch, token });
		if (isExternalAgentIdentityProvider(identityProvider)) {
			return identityInstallCommand({
				os,
				arch,
				provider: identityProvider,
				agentName: agent.name,
			});
		}
		return '';
	}
	const command = $derived(selectedCommand());
	const scriptCommand = $derived(served ? initScriptFetchCommand({ os, arch }) : '');
	const binaryCommand = $derived(served ? binaryDownloadCommand({ os, arch }) : '');

	// Access denials use the fixed existence-hiding hint. Other errors are
	// shown to the authorized caller with any token redacted; an incomplete
	// identity response gets a specific configuration explanation instead of
	// a generic empty-command state.
	const failure = $derived(
		credentials.error ? credentialsFailureHint(credentials.error, token) : ''
	);
	const configurationFailure = $derived(
		credentials.data && !token && !isExternalAgentIdentityProvider(identityProvider)
			? 'The server returned an incomplete identity configuration; no install command is available.'
			: ''
	);

	function load(): void {
		requested = true;
	}

	function retry(): void {
		if (credentials.error) void credentials.refetch();
	}

	let copyTimer: ReturnType<typeof setTimeout> | undefined;
	async function copy(key: string, text: string): Promise<void> {
		if (!text) return;
		try {
			if (!globalThis.navigator?.clipboard) throw new Error('unavailable');
			await globalThis.navigator.clipboard.writeText(text);
			copiedKey = key;
			clearTimeout(copyTimer);
			copyTimer = setTimeout(() => (copiedKey = null), 2000);
		} catch {
			toast.error('Could not reach the clipboard', 'Copy the command manually.');
		}
	}

	const displayCommand = $derived(
		reveal || !token ? command : maskedInstallCommand(command, token)
	);
</script>

{#if !agents.length}
	<p class="text-content-muted mt-2 text-sm" data-testid="external-agent-none">
		No external agents on the latest build.
	</p>
{:else}
	<div class="mt-2 space-y-4" data-testid="external-agent-install">
		<div class="flex flex-wrap items-end gap-3">
			<label class="text-content-muted text-sm">
				Agent
				<select
					class="text-content mt-1 block"
					data-testid="external-agent-select"
					value={agent?.name ?? ''}
					onchange={(event) => {
						selectedName = (event.currentTarget as HTMLSelectElement).value;
						// Re-seed the platform pick from the newly selected agent.
						osOverride = null;
						archOverride = null;
					}}
				>
					{#each agents as candidate (candidate.name)}
						<option value={candidate.name}>
							{candidate.name}
							{candidate.compat ? '(coder-compatible resource)' : ''}
						</option>
					{/each}
				</select>
			</label>
			<label class="text-content-muted text-sm">
				Operating system
				<select
					class="text-content mt-1 block"
					data-testid="external-agent-os"
					value={os}
					onchange={(event) => {
						osOverride = (event.currentTarget as HTMLSelectElement).value as ExternalAgentOs;
					}}
				>
					{#each EXTERNAL_AGENT_OS_VALUES as value (value)}
						<option {value}>{value}</option>
					{/each}
				</select>
			</label>
			<label class="text-content-muted text-sm">
				Architecture
				<select
					class="text-content mt-1 block"
					data-testid="external-agent-arch"
					value={arch}
					onchange={(event) => {
						archOverride = (event.currentTarget as HTMLSelectElement).value as ExternalAgentArch;
					}}
				>
					{#each EXTERNAL_AGENT_ARCH_VALUES as value (value)}
						<option {value}>{value}</option>
					{/each}
				</select>
			</label>
			{#if isExternalAgentIdentityProvider(identityProvider)}
				<label class="text-content-muted text-sm">
					Identity provider
					<select
						class="text-content mt-1 block"
						data-testid="external-agent-identity-provider"
						value={identityProvider ?? ''}
					>
						{#each EXTERNAL_AGENT_IDENTITY_PROVIDERS as provider (provider)}
							<option value={provider} disabled={provider !== identityProvider}>
								{provider}
							</option>
						{/each}
					</select>
				</label>
			{/if}
		</div>

		{#if isExternalAgentIdentityProvider(identityProvider)}
			<p class="text-content-muted text-sm" data-testid="external-agent-identity-note">
				Token-free install: the provider is fixed by the agent's Terraform declaration, and the
				agent name is included for shared-instance disambiguation. No agent token is embedded.
			</p>
		{/if}

		{#if !served}
			<p class="text-content-muted text-sm" role="alert" data-testid="external-agent-unserved">
				This deployment publishes install scripts only for the listed platforms; pick a supported
				operating system and architecture.
			</p>
		{/if}

		{#if !requested}
			<p class="text-content-muted text-sm">
				Load the install command only for callers with connect access. Token agents receive a secret
				command; identity agents receive a token-free command with their declared cloud provider.
			</p>
			<Button size="sm" onclick={load} data-testid="external-agent-load">
				Load install command
			</Button>
		{:else if credentials.isPending}
			<p class="text-content-muted text-sm" role="status" data-testid="external-agent-loading">
				Loading install command…
			</p>
		{:else if failure}
			<p class="text-content-muted text-sm" role="alert" data-testid="external-agent-error">
				{failure}
			</p>
			{#if credentials.error instanceof ApiError && credentials.error.status !== 404}
				<Button size="sm" variant="secondary" onclick={retry}>Retry</Button>
			{/if}
		{:else if configurationFailure}
			<p
				class="text-content-muted text-sm"
				role="alert"
				data-testid="external-agent-configuration-error"
			>
				{configurationFailure}
			</p>
		{:else if command}
			<div class="space-y-3">
				<div>
					<div class="flex items-center justify-between gap-2">
						<h3 class="text-content text-sm font-semibold">Install command</h3>
						<div class="flex gap-2">
							{#if token}
								<Button
									size="sm"
									variant="secondary"
									onclick={() => (reveal = !reveal)}
									data-testid="external-agent-reveal"
								>
									{reveal ? 'Hide token' : 'Show token'}
								</Button>
							{/if}
							<Button
								size="sm"
								onclick={() => void copy('install', command)}
								data-testid="external-agent-copy"
							>
								{copiedKey === 'install' ? 'Copied' : 'Copy'}
							</Button>
						</div>
					</div>
					<p class="text-content-muted mt-1 text-xs">
						{#if token}
							The token is masked on screen; Copy always copies the real command.
							{token && !reveal ? 'Loaded and masked.' : ''}
						{:else}
							Token-free command: the agent will exchange its cloud instance identity; no agent
							token is embedded or displayed.
						{/if}
					</p>
					<pre
						class="font-code text-content mt-2 overflow-x-auto rounded border p-3 text-xs"
						data-testid="external-agent-command">{displayCommand}</pre>
				</div>

				<div>
					<div class="flex items-center justify-between gap-2">
						<h3 class="text-content text-sm font-semibold">Install script only</h3>
						<Button
							size="sm"
							variant="secondary"
							onclick={() => void copy('script', scriptCommand)}
							data-testid="external-agent-script-copy"
						>
							{copiedKey === 'script' ? 'Copied' : 'Copy'}
						</Button>
					</div>
					<p class="text-content-muted mt-1 text-xs">
						Fetches <code>{initScriptUrl(os, arch)}</code> — the script carries no secret; {token
							? 'the token arrives'
							: 'the identity provider and agent name arrive'} through the environment of the install
						command above.
					</p>
					<pre
						class="font-code text-content mt-2 overflow-x-auto rounded border p-3 text-xs"
						data-testid="external-agent-script-command">{scriptCommand}</pre>
				</div>

				<div>
					<div class="flex items-center justify-between gap-2">
						<h3 class="text-content text-sm font-semibold">Agent binary only</h3>
						<Button
							size="sm"
							variant="secondary"
							onclick={() => void copy('binary', binaryCommand)}
							data-testid="external-agent-binary-copy"
						>
							{copiedKey === 'binary' ? 'Copied' : 'Copy'}
						</Button>
					</div>
					<p class="text-content-muted mt-1 text-xs">
						Deployments that publish <code>external_agent_binary_dir</code> serve this download; others
						answer 404.
					</p>
					<pre
						class="font-code text-content mt-2 overflow-x-auto rounded border p-3 text-xs"
						data-testid="external-agent-binary-command">{binaryCommand}</pre>
				</div>
			</div>
		{:else}
			<p class="text-content-muted text-sm" role="alert">
				The credential loaded, but this platform has no install command.
			</p>
		{/if}
	</div>
{/if}
