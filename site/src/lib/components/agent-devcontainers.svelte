<script lang="ts">
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import { resolve } from '$app/paths';
	import {
		DEVCONTAINER_STATUS_LABELS,
		devcontainerStatus,
		type Devcontainer,
	} from '$lib/api/devcontainers';
	import {
		agentDevcontainersQueryOptions,
		deleteDevcontainerMutationOptions,
		devcontainerKeys,
		followAgentDevcontainers,
		recreateDevcontainerMutationOptions,
		releaseAgentDevcontainers,
	} from '$lib/api/queries/devcontainers';
	import { ApiError } from '$lib/api/client';
	import {
		DELEGABLE_PORT_SHARE_LEVELS,
		type DelegablePortShareLevel,
	} from '$lib/api/ports';
	import { upsertPortShareMutationOptions } from '$lib/api/queries/ports';
	import type { WorkspaceAgent, WorkspaceStatus } from '$lib/api/types.gen';
	import StatusChip from '$lib/components/status-chip.svelte';
	import Button from '$lib/components/ui/button.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { isTerminalTargetReady } from '$lib/status';
	import { writeClipboard } from '$lib/terminal/clipboard';
	import { terminalHref } from '$lib/urls';

	interface Props {
		owner: string;
		workspace: string;
		/** Workspace id; port shares are keyed by id, not by name. */
		workspaceId: string;
		/** The parent agent whose children are listed (spec 38 section 18). */
		agent: WorkspaceAgent;
		/** Every latest-build agent, used to resolve each child's readiness. */
		agents: WorkspaceAgent[];
		workspaceStatus: WorkspaceStatus;
	}

	let { owner, workspace, workspaceId, agent, agents, workspaceStatus }: Props = $props();

	const queryClient = useQueryClient();
	// Depend on the id STRING, not the `agent` object: every workspace
	// query refetch (each event-stream wake invalidates the workspace
	// keys) delivers fresh resource objects, and an effect tracking the
	// object would tear down and re-open the watch on pure identity churn.
	const agentId = $derived(agent.id);
	const containers = reactiveQuery(() => agentDevcontainersQueryOptions(agentId));
	const rows = $derived(containers.data ?? []);

	// Follow the SSE watch while this block is mounted (spec 38 replaces the
	// WS watch with the spec-21 SSE stream; unmounted route degrades to
	// polling inside the follow registry).
	$effect(() => {
		followAgentDevcontainers(agentId, queryClient);
		return () => releaseAgentDevcontainers(agentId);
	});

	const recreate = createMutation(() => recreateDevcontainerMutationOptions());
	const remove = createMutation(() => deleteDevcontainerMutationOptions());
	let busy = $state<{ id: string; verb: 'recreate' | 'delete' } | null>(null);
	let actionFailure = $state<string | null>(null);
	let pendingDelete = $state<Devcontainer | null>(null);
	let confirmOpen = $state(false);

	const error = $derived(containers.error);
	// 404 on the list route means the devcontainer control plane is not
	// mounted in this build; render that honestly instead of an empty list.
	const notMounted = $derived(error instanceof ApiError && error.status === 404);
	const listFailure = $derived(
		error && !notMounted ? ((error as Error).message ?? String(error)) : null
	);

	function isBusy(container: Devcontainer, verb: 'recreate' | 'delete'): boolean {
		return busy?.id === container.id && busy.verb === verb;
	}

	async function invalidate(): Promise<void> {
		await queryClient.invalidateQueries({ queryKey: devcontainerKeys.all });
	}

	async function rebuild(container: Devcontainer) {
		actionFailure = null;
		busy = { id: container.id, verb: 'recreate' };
		try {
			await recreate.mutateAsync({ agentId: agent.id, id: container.id });
			await invalidate();
		} catch (err) {
			actionFailure = err instanceof Error ? err.message : String(err);
		} finally {
			busy = null;
		}
	}

	async function confirmDelete() {
		const target = pendingDelete;
		if (!target) return;
		actionFailure = null;
		busy = { id: target.id, verb: 'delete' };
		try {
			await remove.mutateAsync({ agentId: agent.id, id: target.id });
			confirmOpen = false;
			pendingDelete = null;
			await invalidate();
		} catch (err) {
			actionFailure = err instanceof Error ? err.message : String(err);
		} finally {
			busy = null;
		}
	}

	function openConfirm(container: Devcontainer) {
		actionFailure = null;
		pendingDelete = container;
		confirmOpen = true;
	}

	function shortDigest(digest: string | null | undefined): string {
		if (!digest) return 'Not pinned yet';
		return `sha256:${digest.replace(/^sha256:/, '').slice(0, 12)}`;
	}

	function terminalReady(container: Devcontainer): boolean {
		const child = agents.find((candidate) => candidate.id === container.agent_id);
		return container.status === 'running' && isTerminalTargetReady(workspaceStatus, child);
	}

	// Child connection controls (mirrors the reference AgentDevcontainerCard:
	// a child is an ordinary agent, so SSH, port forwarding, and port shares
	// reach it by its own name). The CLI/server decide authorization on use —
	// these controls only name the child and hand the command over.
	const upsertShare = createMutation(() =>
		upsertPortShareMutationOptions(workspaceId, queryClient)
	);
	const SHARE_LEVEL_LABELS: Record<DelegablePortShareLevel, string> = {
		authenticated: 'Any signed-in user',
		organization: 'Organization members',
		public: 'Anyone with the port URL',
	};

	/** The child agent row from the mounted WorkspaceView agents, if present. */
	function childAgent(container: Devcontainer): WorkspaceAgent | undefined {
		return agents.find((candidate) => candidate.id === container.agent_id);
	}
	/** A child can only be dialed/shared while its agent row exists: a
	 *  deleted or not-yet-projected child has nothing behind the name. */
	function childPresent(container: Devcontainer): boolean {
		return childAgent(container) !== undefined;
	}
	function childMissingTitle(container: Devcontainer): string {
		return childPresent(container)
			? ''
			: 'The child agent is not in the latest build yet, so it cannot be reached';
	}

	function sshCommand(container: Devcontainer): string {
		return `libredev ssh ${owner}/${workspace}.${container.name}`;
	}
	function forwardCommand(container: Devcontainer): string {
		const hint =
			container.forward_ports.length > 0 ? String(container.forward_ports[0]) : 'REMOTE';
		return `libredev port-forward ${owner}/${workspace} --agent ${container.name} --tcp LOCAL:${hint}`;
	}

	let copyNotice = $state<{ key: string; ok: boolean } | null>(null);
	async function copyCommand(container: Devcontainer, verb: 'ssh' | 'forward'): Promise<void> {
		if (!childPresent(container)) return;
		const command = verb === 'ssh' ? sshCommand(container) : forwardCommand(container);
		const ok = await writeClipboard(command);
		copyNotice = { key: `${container.id}:${verb}`, ok };
	}

	let sharePorts = $state<Record<string, string>>({});
	let shareLevels = $state<Record<string, DelegablePortShareLevel>>({});
	let sharedNotice = $state<string | null>(null);
	function sharePortDraft(container: Devcontainer): string {
		return sharePorts[container.id] ?? '';
	}
	function shareLevelFor(container: Devcontainer): DelegablePortShareLevel {
		return shareLevels[container.id] ?? 'authenticated';
	}
	function sharePortNumber(container: Devcontainer): number {
		return Number(sharePortDraft(container));
	}
	function sharePortValid(container: Devcontainer): boolean {
		const raw = sharePortDraft(container);
		const port = Number(raw);
		return raw !== '' && Number.isInteger(port) && port >= 9 && port <= 65_535;
	}
	function isSharingRow(container: Devcontainer): boolean {
		return upsertShare.isPending && upsertShare.variables?.agent_name === container.name;
	}
	const shareFailure = $derived(
		upsertShare.error
			? ((upsertShare.error as Error).message ?? String(upsertShare.error))
			: null
	);
	async function shareChildPort(container: Devcontainer): Promise<void> {
		if (!childPresent(container) || !sharePortValid(container)) return;
		sharedNotice = null;
		try {
			await upsertShare.mutateAsync({
				agent_name: container.name,
				port: sharePortNumber(container),
				share_level: shareLevelFor(container),
				protocol: 'http',
			});
			sharedNotice = container.id;
		} catch {
			// Rendered through `shareFailure`: the server's answer (workspace
			// update permission, template cap, foreign agent) stays verbatim.
		}
	}
</script>

{#if notMounted}
	<p class="text-content-muted mt-2 text-sm">
		The devcontainer routes are not served by this deployment yet, so child containers cannot be
		listed. Nothing was fabricated.
	</p>
{:else if listFailure}
	<div class="mb-2 rounded-md border border-[var(--ld-danger)] p-3" role="alert" aria-live="polite">
		<p class="text-sm font-medium text-[var(--ld-danger)]">Container list unavailable</p>
		<p class="text-content-muted mt-1 text-sm">{listFailure}</p>
	</div>
{/if}

{#if actionFailure}
	<div class="mb-2 rounded-md border border-[var(--ld-danger)] p-3" role="alert" aria-live="polite">
		<p class="text-sm font-medium text-[var(--ld-danger)]">Action refused</p>
		<p class="text-content-muted mt-1 text-sm">{actionFailure}</p>
	</div>
{/if}

{#if shareFailure}
	<div class="mb-2 rounded-md border border-[var(--ld-danger)] p-3" role="alert" aria-live="polite">
		<p class="text-sm font-medium text-[var(--ld-danger)]">Port share refused</p>
		<p class="text-content-muted mt-1 text-sm">{shareFailure}</p>
	</div>
{/if}

{#if containers.isPending}
	<p class="text-content-muted mt-2 text-sm" role="status">
		Loading dev containers for agent {agent.name}…
	</p>
{:else if rows.length > 0}
	<h3 class="text-content mt-4 text-xs font-semibold tracking-wide uppercase">
		Agent {agent.name}
	</h3>
	<ul class="divide-line mt-1 divide-y text-sm">
		{#each rows as container (container.id)}
			{@const child = childAgent(container)}
			<li class="py-3">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<span class="text-content font-medium">{container.name}</span>
					<div class="flex flex-wrap items-center gap-2">
						<!-- `error` reads on the failed tone; the label keeps the
						     devcontainer vocabulary. -->
						<StatusChip
							status={container.status === 'error' ? 'failed' : container.status}
							label={DEVCONTAINER_STATUS_LABELS[devcontainerStatus(container.status)]}
						/>
						{#if container.dirty}
							<span
								class="border-line rounded-full border px-2 py-0.5 text-xs"
								title="The recorded config changed; rebuild to converge."
							>
								Out of date
							</span>
						{/if}
						{#if !child}
							<span
								class="border-line rounded-full border px-2 py-0.5 text-xs"
								title="The devcontainer record has no agent row in the latest build"
							>
								No agent in latest build
							</span>
						{/if}
						<!-- Spec 38 section 15: a child's terminal opens against the
						     child agent directly; children are ordinary agents. -->
						<Button
							size="sm"
							variant="ghost"
							aria-label={`Open terminal in ${container.name}`}
							disabled={!terminalReady(container)}
							title={terminalReady(container)
								? undefined
								: 'The container and its agent must be running and ready'}
							onclick={() => {
								if (!terminalReady(container)) return;
								window.location.href = resolve(
									terminalHref({ owner, workspace, agent: container.name })
								);
							}}
						>
							Terminal
						</Button>
						<!-- SSH and TCP forwarding ride the same authorized lanes the
						     root agents use; the child's name is the whole difference
						     and the server still makes every connect/scope call. -->
						<Button
							size="sm"
							variant="ghost"
							aria-label={`Copy the SSH command for ${container.name}`}
							disabled={!child}
							title={child ? sshCommand(container) : childMissingTitle(container)}
							onclick={() => void copyCommand(container, 'ssh')}
						>
							SSH
						</Button>
						{#if copyNotice?.key === `${container.id}:ssh`}
							<span class="text-content-faint text-xs" role="status">
								{copyNotice?.ok
									? 'SSH command copied'
									: 'Clipboard unavailable — run the command shown in the button tooltip'}
							</span>
						{/if}
						<Button
							size="sm"
							variant="ghost"
							aria-label={`Copy the port-forward command for ${container.name}`}
							disabled={!child}
							title={child ? forwardCommand(container) : childMissingTitle(container)}
							onclick={() => void copyCommand(container, 'forward')}
						>
							Forward
						</Button>
						{#if copyNotice?.key === `${container.id}:forward`}
							<span class="text-content-faint text-xs" role="status">
								{copyNotice?.ok
									? 'Forward command copied'
									: 'Clipboard unavailable — run the command shown in the button tooltip'}
							</span>
						{/if}
						<Button
							size="sm"
							variant="outline"
							aria-label={`Rebuild ${container.name}`}
							disabled={container.status === 'deleting'}
							loading={isBusy(container, 'recreate')}
							onclick={() => void rebuild(container)}
						>
							Rebuild
						</Button>
						<Button
							size="sm"
							variant="destructive"
							aria-label={`Delete ${container.name}`}
							disabled={container.status === 'deleting'}
							onclick={() => openConfirm(container)}
						>
							Delete
						</Button>
					</div>
				</div>
				<dl class="text-content-muted mt-2 grid gap-x-8 gap-y-1 sm:grid-cols-2">
					<div class="flex justify-between gap-4">
						<dt>Image</dt>
						<dd class="font-code text-xs" title={container.image}>{container.image}</dd>
					</div>
					<div class="flex justify-between gap-4">
						<dt>Image digest</dt>
						<dd class="font-code text-xs" title={container.image_digest ?? ''}>
							{shortDigest(container.image_digest)}
						</dd>
					</div>
					<div class="flex justify-between gap-4">
						<dt>Folder</dt>
						<dd class="font-code text-xs" title={container.workspace_folder}>
							{container.workspace_folder}
						</dd>
					</div>
					<div class="flex justify-between gap-4">
						<dt>Forwarded ports</dt>
						<dd class="font-code text-xs">
							{container.forward_ports.length > 0
								? container.forward_ports.join(', ')
								: 'None advertised'}
						</dd>
					</div>
				</dl>
				{#if container.error}
					<p
						class="font-code mt-2 rounded border border-[var(--ld-danger)] px-2 py-1 text-xs text-[var(--ld-danger)]"
					>
						{container.error}
					</p>
				{/if}
				<!-- Child port sharing: the same port-share route the Ports panel
				     uses, named by the child. The server answers permission and
				     template-cap denials; this panel renders them verbatim. -->
				<div class="mt-2 flex flex-wrap items-center gap-2">
					<label class="sr-only" for={`share-child-port-${container.id}`}>
						Port to share on {container.name}
					</label>
					<input
						id={`share-child-port-${container.id}`}
						class="border-line bg-canvas text-content font-code w-24 rounded border px-1.5 py-0.5 text-xs"
						type="number"
						min="9"
						max="65535"
						placeholder="port"
						list={`share-child-ports-${container.id}`}
						value={sharePortDraft(container)}
						disabled={!child}
						title={child ? undefined : childMissingTitle(container)}
						oninput={(event) =>
							(sharePorts[container.id] = (event.target as HTMLInputElement).value)}
					/>
					{#if container.forward_ports.length > 0}
						<datalist id={`share-child-ports-${container.id}`}>
							{#each container.forward_ports as port (port)}
								<option value={String(port)}></option>
							{/each}
						</datalist>
					{/if}
					<label class="sr-only" for={`share-child-level-${container.id}`}>
						Share level for {container.name}
					</label>
					<select
						id={`share-child-level-${container.id}`}
						class="border-line bg-canvas text-content rounded border px-1.5 py-0.5 text-xs"
						value={shareLevelFor(container)}
						disabled={!child}
						onchange={(event) =>
							(shareLevels[container.id] = (event.target as HTMLSelectElement)
								.value as DelegablePortShareLevel)}
					>
						{#each DELEGABLE_PORT_SHARE_LEVELS as level (level)}
							<option value={level}>{SHARE_LEVEL_LABELS[level]}</option>
						{/each}
					</select>
					<Button
						size="sm"
						variant="outline"
						aria-label={`Share a port on ${container.name}`}
						loading={isSharingRow(container)}
						disabled={!child || !sharePortValid(container) || isSharingRow(container)}
						onclick={() => void shareChildPort(container)}
					>
						Share port
					</Button>
					{#if sharedNotice === container.id}
						<span class="text-content-faint text-xs" role="status">
							Port shared — the stored level already had to pass the template cap
							server-side.
						</span>
					{/if}
				</div>
			</li>
		{/each}
	</ul>
{:else if !error}
	<p class="text-content-muted mt-1 text-sm">
		No dev containers under agent {agent.name} on the latest build.
	</p>
{/if}

<Dialog bind:open={confirmOpen} title="Delete dev container?">
	<p>
		Deleting
		<span class="font-code">{pendingDelete?.name ?? 'the container'}</span>
		drains the child agent, removes its container and anonymous volumes, and deletes its record. This
		cannot be undone; the next build whose resources declare the devcontainer re-creates the child.
	</p>
	{#snippet footer()}
		<Button variant="outline" onclick={() => (confirmOpen = false)}>Cancel</Button>
		<Button
			variant="destructive"
			loading={busy?.verb === 'delete' && busy.id === pendingDelete?.id}
			onclick={() => void confirmDelete()}
		>
			Delete container
		</Button>
	{/snippet}
</Dialog>
