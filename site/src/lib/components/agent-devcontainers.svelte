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
	import type { WorkspaceAgent } from '$lib/api/types.gen';
	import StatusChip from '$lib/components/status-chip.svelte';
	import Button from '$lib/components/ui/button.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { terminalHref } from '$lib/urls';

	interface Props {
		owner: string;
		workspace: string;
		/** The parent agent whose children are listed (spec 38 section 18). */
		agent: WorkspaceAgent;
	}

	let { owner, workspace, agent }: Props = $props();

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

{#if rows.length > 0}
	<h3 class="text-content mt-4 text-xs font-semibold tracking-wide uppercase">
		Agent {agent.name}
	</h3>
	<ul class="divide-line mt-1 divide-y text-sm">
		{#each rows as container (container.id)}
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
						<!-- Spec 38 section 15: a child's terminal opens against the
						     child agent directly; children are ordinary agents. -->
						<a
							class="text-action hover:underline"
							aria-label={`Open terminal in ${container.name}`}
							href={resolve(terminalHref({ owner, workspace, agent: container.name }))}
						>
							Terminal
						</a>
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
			</li>
		{/each}
	</ul>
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
