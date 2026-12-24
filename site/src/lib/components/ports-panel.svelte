<script lang="ts">
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import {
		DELEGABLE_PORT_SHARE_LEVELS,
		portShareKey,
		type DelegablePortShareLevel,
		type PortShare,
		type PortShareProtocol,
	} from '$lib/api/ports';
	import {
		deletePortShareMutationOptions,
		portSharesQueryOptions,
		upsertPortShareMutationOptions,
	} from '$lib/api/queries/ports';
	import { templateByIdQueryOptions } from '$lib/api/queries/templates';
	import type { WorkspaceAgent } from '$lib/api/types.gen';
	import AgentListeningPorts from '$lib/components/agent-ports.svelte';
	import Button from '$lib/components/ui/button.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import {
		isPortShareLevel,
		portShareCapExplanation,
		portShareLevelAllowed,
		type PortShareLevel,
	} from '$lib/template-settings';

	interface Props {
		owner: string;
		workspace: string;
		/** Workspace id; the port-share routes are keyed by id, not by name. */
		workspaceId: string;
		/** Template of this workspace; carries the maximum port-sharing cap. */
		templateId?: string;
		/** Every latest-build agent, dev container children included. Roots
		 *  own the defaults; children are first-class listening-port and
		 *  share targets (the server authorizes every live latest-build
		 *  agent, root or child). */
		agents: WorkspaceAgent[];
	}

	let { owner, workspace, workspaceId, templateId = '', agents }: Props = $props();

	const queryClient = useQueryClient();
	// Root agents keep every default (first-share fallback, CLI bare target);
	// dev container children are listed next to them instead of being
	// dropped — they are ordinary agents to the listening-ports and
	// port-share routes, and the server keeps making the authorization calls.
	const rootAgents = $derived(agents.filter((agent) => !agent.parent_id));
	const childAgents = $derived(agents.filter((agent) => Boolean(agent.parent_id)));
	function parentLabel(agent: WorkspaceAgent): string {
		const parent = agents.find((candidate) => candidate.id === agent.parent_id);
		return parent?.name ?? agent.parent_id ?? '';
	}

	const sharesQuery = reactiveQuery(() => portSharesQueryOptions(workspaceId));
	const shares = $derived(sharesQuery.data ?? []);
	const sharesForbidden = $derived(
		sharesQuery.error instanceof ApiError && sharesQuery.error.status === 403
	);
	const sharesFailure = $derived(
		sharesQuery.error && !sharesForbidden
			? ((sharesQuery.error as Error).message ?? String(sharesQuery.error))
			: null
	);

	// The template carries the maximum delegable level. A member who can
	// manage the workspace but not read the template still gets the panel;
	// the cap row then says the cap is unknown and the server keeps
	// enforcing it on save.
	const templateQuery = reactiveQuery(() => templateByIdQueryOptions(templateId));
	const cap = $derived(
		isPortShareLevel(templateQuery.data?.max_port_share_level)
			? (templateQuery.data?.max_port_share_level as PortShareLevel)
			: undefined
	);
	const selectableLevels = $derived(
		cap
			? DELEGABLE_PORT_SHARE_LEVELS.filter((level) => portShareLevelAllowed(level, cap))
			: [...DELEGABLE_PORT_SHARE_LEVELS]
	);
	const defaultLevel = $derived<DelegablePortShareLevel>(
		selectableLevels[0] ?? 'authenticated'
	);

	const upsertShare = createMutation(() =>
		upsertPortShareMutationOptions(workspaceId, queryClient)
	);
	const revokeShare = createMutation(() =>
		deletePortShareMutationOptions(workspaceId, queryClient)
	);

	const LEVEL_LABELS: Record<DelegablePortShareLevel, string> = {
		authenticated: 'Any signed-in user',
		organization: 'Organization members',
		public: 'Anyone with the port URL',
	};

	// Create-form draft. The agent select falls back to the first ROOT agent
	// (the unchanged default); picking a dev container child is explicit and
	// the server still decides whether the share is authorized and within the
	// template cap.
	let draftAgent = $state('');
	let draftPort = $state('');
	let draftLevel = $state<DelegablePortShareLevel>('authenticated');
	let draftProtocol = $state<PortShareProtocol>('http');
	const draftAgentName = $derived(draftAgent || (rootAgents[0]?.name ?? ''));
	const effectiveDraftLevel = $derived(
		selectableLevels.includes(draftLevel) ? draftLevel : defaultLevel
	);
	const draftPortNumber = $derived(Number(draftPort));
	const draftPortValid = $derived(
		draftPort !== '' &&
			Number.isInteger(draftPortNumber) &&
			draftPortNumber >= 9 &&
			draftPortNumber <= 65_535
	);
	const canCreate = $derived(
		Boolean(draftAgentName) && draftPortValid && selectableLevels.length > 0
	);

	// Per-row update drafts, keyed by `agent/port`, so editing one row never
	// rewrites another row's selects.
	let rowDrafts = $state<Record<string, { level: DelegablePortShareLevel; protocol: PortShareProtocol }>>({});
	function rowDraft(share: PortShare) {
		const key = portShareKey(share.agentName, share.port);
		const stored = rowDrafts[key];
		if (stored) return stored;
		return {
			level: isDelegableLevel(share.shareLevel) ? share.shareLevel : defaultLevel,
			protocol: share.protocol === 'https' ? 'https' : 'http',
		} as { level: DelegablePortShareLevel; protocol: PortShareProtocol };
	}
	function isDelegableLevel(level: string): level is DelegablePortShareLevel {
		return (DELEGABLE_PORT_SHARE_LEVELS as readonly string[]).includes(level);
	}

	// A revoke asks first: revoking drops access immediately for whoever is
	// using the port. One row confirms at a time.
	let revokeTarget = $state<string | null>(null);

	// The most recent mutation failure, shown once per panel. Upsert
	// invalidates the shares list on success and revoke on settle, so a
	// settled list is truthful even when a revoke raced away.
	const mutationError = $derived(
		upsertShare.error ?? revokeShare.error ?? null
	);
	const mutationErrorText = $derived(
		mutationError instanceof ApiError
			? mutationError.validations?.length
				? `${mutationError.message} (${mutationError.validations[0].field}: ${mutationError.validations[0].detail})`
				: mutationError.message
			: mutationError
				? ((mutationError as Error).message ?? String(mutationError))
				: null
	);
	function isUpsertingRow(key: string): boolean {
		const variables = upsertShare.variables;
		return Boolean(
			upsertShare.isPending &&
				variables &&
				portShareKey(variables.agent_name, variables.port) === key
		);
	}
	function isRevokingRow(key: string): boolean {
		const variables = revokeShare.variables;
		return Boolean(
			revokeShare.isPending &&
				variables &&
				portShareKey(variables.agentName, variables.port) === key
		);
	}

	async function submitUpsert(agentName: string, port: number, level: DelegablePortShareLevel, protocol: PortShareProtocol) {
		await upsertShare.mutateAsync({ agent_name: agentName, port, share_level: level, protocol });
	}

	async function createShare() {
		if (!canCreate) return;
		try {
			await submitUpsert(draftAgentName, draftPortNumber, effectiveDraftLevel, draftProtocol);
			draftPort = '';
		} catch {
			// Rendered through mutationErrorText; state is kept for a retry.
		}
	}

	async function updateShare(share: PortShare) {
		const draft = rowDraft(share);
		try {
			await submitUpsert(share.agentName, share.port, draft.level, draft.protocol);
		} catch {
			// Rendered through mutationErrorText.
		}
	}

	async function confirmRevoke(agentName: string, port: number) {
		try {
			await revokeShare.mutateAsync({ agentName, port });
			revokeTarget = null;
		} catch {
			// A 404 here means the share was already revoked; the invalidation
			// settles the list and the row disappears on the next answer.
		}
	}

	function shareTitle(share: PortShare): string {
		return share.shareLevel === 'owner'
			? 'owner-only (stored level this panel never writes; revoking still works)'
			: `${share.shareLevel} · ${share.protocol}`;
	}
</script>

<p class="text-content-muted mt-2 text-sm">
	TCP ports each agent's own scanner observed LISTENing inside the workspace, updated by an
	authorized stream with polling fallback. Nothing here is probed from the browser and nothing is
	invented: an agent that has not reported shows as no data. Forwarding is TCP-only (<span
		class="font-code"
	>
		libredev port-forward {owner}/{workspace} --tcp LOCAL:REMOTE
	</span>).
	Port visibility is managed per port below — it is not the workspace collaborator ACL on the
	settings pages. Listening-port scans and port shares include dev container agents too; the CLI
	reaches a child with
	<span class="font-code">--agent NAME</span> (or <span class="font-code"
		>owner/workspace.agent</span
	>).
</p>

{#if agents.length === 0}
	<p class="text-content-muted mt-2 text-sm">No agents on the latest build.</p>
{:else}
	{#if rootAgents.length === 0}
		<p class="text-content-muted mt-2 text-sm">
			No root agents on the latest build; the dev container agents below still report their own
			listeners.
		</p>
	{/if}
	{#if rootAgents.length > 0}
		<div class="mt-3 grid gap-4 lg:grid-cols-2">
			{#each rootAgents as agent (agent.id)}
				<AgentListeningPorts {owner} {workspace} {agent} />
			{/each}
		</div>
	{/if}
	{#if childAgents.length > 0}
		<h4 class="text-content mt-4 text-xs font-semibold tracking-wide uppercase">
			Dev container agents
		</h4>
		<p class="text-content-muted mt-1 text-sm">
			Children are ordinary agents: their own scanners report here, the server authorizes
			forwarding to them, and the share selector below lists them next to the roots.
		</p>
		<div class="mt-2 grid gap-4 lg:grid-cols-2">
			{#each childAgents as agent (agent.id)}
				<AgentListeningPorts
					{owner}
					{workspace}
					{agent}
					note={`dev container · under ${parentLabel(agent)}`}
				/>
			{/each}
		</div>
	{/if}
{/if}

<section class="mt-6" aria-labelledby="port-sharing-heading">
	<h3 class="text-content text-sm font-semibold" id="port-sharing-heading">Port sharing</h3>

	<p class="text-content-muted mt-1 text-sm" data-port-share-cap={cap ?? 'unknown'}>
		{#if templateQuery.isPending && templateId}
			Loading the template's port-sharing cap…
		{:else if cap}
			Template cap: <span class="font-code">{cap}</span> — {portShareCapExplanation(cap)}
		{:else if templateId}
			The template's cap is not readable from here, so every delegable level is offered; the
			server still refuses a level beyond the cap when saving.
		{:else}
			No template is attached to this view, so the cap is enforced server-side on save.
		{/if}
	</p>

	{#if sharesQuery.isPending}
		<p class="text-content-muted mt-2 text-sm" role="status">Loading port shares…</p>
	{:else if sharesForbidden}
		<p class="text-content-muted mt-2 text-sm">
			Workspace read permission is required to list port shares.
		</p>
	{:else if sharesFailure}
		<p class="text-content-muted mt-2 text-sm" role="alert">
			Port shares unavailable: {sharesFailure}
		</p>
	{:else if shares.length === 0}
		<p class="text-content-muted mt-2 text-sm">
			No shared ports — every port is reachable only by its owner right now.
		</p>
	{:else}
		<ul class="mt-2 space-y-2">
			{#each shares as share (portShareKey(share.agentName, share.port))}
				{@const key = portShareKey(share.agentName, share.port)}
				{@const draft = rowDraft(share)}
				<li class="border-line rounded border p-2">
					<div class="flex flex-wrap items-center gap-2 text-sm">
						<span class="font-code text-content font-medium">{share.agentName}:{share.port}</span>
						<span class="text-content-muted text-xs" title={shareTitle(share)}>
							{share.shareLevel === 'owner' ? 'owner (stored)' : share.shareLevel} · {share.protocol}
						</span>
						{#if isDelegableLevel(share.shareLevel)}
							<label class="sr-only" for={`share-level-{key}`}>
								Share level for {share.agentName} port {share.port}
							</label>
							<select
								id={`share-level-{key}`}
								class="border-line bg-canvas text-content rounded border px-1.5 py-0.5 text-xs"
								value={draft.level}
								disabled={selectableLevels.length === 0 || isUpsertingRow(key)}
								onchange={(event) =>
									(rowDrafts[key] = {
										...draft,
										level: (event.target as HTMLSelectElement)
											.value as DelegablePortShareLevel,
									})}
							>
								{#each selectableLevels as level (level)}
									<option value={level}>{LEVEL_LABELS[level]}</option>
								{/each}
							</select>
							<label class="sr-only" for={`share-protocol-{key}`}>
								Protocol for {share.agentName} port {share.port}
							</label>
							<select
								id={`share-protocol-{key}`}
								class="border-line bg-canvas text-content rounded border px-1.5 py-0.5 text-xs"
								value={draft.protocol}
								disabled={isUpsertingRow(key)}
								onchange={(event) =>
									(rowDrafts[key] = {
										...draft,
										protocol: (event.target as HTMLSelectElement)
											.value as PortShareProtocol,
									})}
							>
								<option value="http">http</option>
								<option value="https">https</option>
							</select>
							<Button
								size="sm"
								variant="ghost"
								loading={isUpsertingRow(key)}
								disabled={!isDelegableLevel(draft.level) || isUpsertingRow(key)}
								onclick={() => void updateShare(share)}
							>
								Update
							</Button>
						{:else}
							<span class="text-content-faint text-xs">
								Stored level {share.shareLevel} is not writable here; revoking still works.
							</span>
						{/if}
						{#if revokeTarget === key}
							<span
								class="flex flex-wrap items-center gap-2"
								role="alertdialog"
								aria-label={`Revoke the share on ${share.agentName} port ${share.port}?`}
							>
								<span class="text-content text-xs">
									Revoke {share.agentName}:{share.port}? Anyone sharing it beyond the
									workspace loses access immediately.
								</span>
								<Button
									size="sm"
									variant="outline"
									loading={isRevokingRow(key)}
									disabled={isRevokingRow(key)}
									onclick={() => void confirmRevoke(share.agentName, share.port)}
								>
									Confirm revoke
								</Button>
								<Button
									size="sm"
									variant="ghost"
									disabled={isRevokingRow(key)}
									onclick={() => (revokeTarget = null)}
								>
									Cancel
								</Button>
							</span>
						{:else}
							<Button
								size="sm"
								variant="ghost"
								disabled={revokeTarget !== null || isRevokingRow(key)}
								onclick={() => (revokeTarget = key)}
							>
								Revoke
							</Button>
						{/if}
					</div>
				</li>
			{/each}
		</ul>
	{/if}

	{#if mutationErrorText}
		<p class="mt-2 text-sm text-[var(--ld-danger)]" role="alert" aria-live="polite">
			{mutationErrorText}
		</p>
	{/if}

	<div class="border-line mt-3 rounded border p-2">
		<h4 class="text-content text-xs font-semibold">Share a port</h4>
		{#if selectableLevels.length === 0}
			<p class="text-content-muted mt-1 text-sm">
				The template cap is <span class="font-code">owner</span>: port sharing is disabled for
				this workspace and no level can be delegated.
			</p>
		{:else}
			<div class="mt-2 flex flex-wrap items-center gap-2 text-sm">
				<label class="sr-only" for="share-new-agent">Agent</label>
				<select
					id="share-new-agent"
					class="border-line bg-canvas text-content rounded border px-1.5 py-0.5 text-xs"
					value={draftAgent}
					disabled={agents.length === 0}
					onchange={(event) => (draftAgent = (event.target as HTMLSelectElement).value)}
				>
					<option value="">
						{rootAgents[0]?.name
							? `Default: ${rootAgents[0].name}`
							: childAgents.length > 0
								? 'Choose an agent (no root default)'
								: 'No agents'}
					</option>
					{#if rootAgents.length > 0}
						<optgroup label="Agents">
							{#each rootAgents as agent (agent.id)}
								<option value={agent.name}>{agent.name}</option>
							{/each}
						</optgroup>
					{/if}
					{#if childAgents.length > 0}
						<optgroup label="Dev container agents">
							{#each childAgents as agent (agent.id)}
								<option value={agent.name}>
									{agent.name} (under {parentLabel(agent)})
								</option>
							{/each}
						</optgroup>
					{/if}
				</select>
				<label class="sr-only" for="share-new-port">Port</label>
				<input
					id="share-new-port"
					class="border-line bg-canvas text-content font-code w-24 rounded border px-1.5 py-0.5 text-xs"
					type="number"
					min="9"
					max="65535"
					placeholder="port"
					bind:value={draftPort}
				/>
				<label class="sr-only" for="share-new-level">Share level</label>
				<select
					id="share-new-level"
					class="border-line bg-canvas text-content rounded border px-1.5 py-0.5 text-xs"
					value={effectiveDraftLevel}
					onchange={(event) => (draftLevel = (event.target as HTMLSelectElement)
						.value as DelegablePortShareLevel)}
				>
					{#each selectableLevels as level (level)}
						<option value={level}>{LEVEL_LABELS[level]}</option>
					{/each}
				</select>
				<label class="sr-only" for="share-new-protocol">Protocol</label>
				<select
					id="share-new-protocol"
					class="border-line bg-canvas text-content rounded border px-1.5 py-0.5 text-xs"
					value={draftProtocol}
					onchange={(event) => (draftProtocol = (event.target as HTMLSelectElement)
						.value as PortShareProtocol)}
				>
					<option value="http">http</option>
					<option value="https">https</option>
				</select>
				<Button
					size="sm"
					variant="outline"
					loading={upsertShare.isPending}
					disabled={!canCreate}
					onclick={() => void createShare()}
				>
					Share
				</Button>
			</div>
			<p class="text-content-faint mt-1 text-xs">
				Ports 9-65535 (0-8 are reserved); the level may not exceed the template cap; re-sharing
				an already-shared agent/port replaces its level and protocol. Dev container agents can
				be shared and forwarded like roots; the CLI reaches them with --agent /
				owner/workspace.agent.
			</p>
		{/if}
	</div>
</section>
