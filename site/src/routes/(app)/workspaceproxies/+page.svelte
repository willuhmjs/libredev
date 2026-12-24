<script lang="ts">
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import {
		createWorkspaceProxy,
		deleteWorkspaceProxy,
		listWorkspaceProxies,
		rotateWorkspaceProxyToken,
		updateWorkspaceProxy,
		type UpdateWorkspaceProxyRequest,
		type WorkspaceProxy,
	} from '$lib/api/workspace-proxies';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { toast } from '$lib/toast';
	import type { HTMLFormAttributes } from 'svelte/elements';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const PROXIES_QUERY_KEY = ['workspace-proxies'];

	const queryClient = useQueryClient();
	const proxies = createQuery(() => ({
		queryKey: PROXIES_QUERY_KEY,
		queryFn: () => listWorkspaceProxies(),
	}));

	const createProxy = createMutation(() => ({
		mutationFn: () =>
			createWorkspaceProxy({
				name: proxyName.trim(),
				...(displayName.trim() ? { display_name: displayName.trim() } : {}),
				...(wildcard.trim() ? { wildcard_hostname: wildcard.trim() } : {}),
			}),
	}));

	let proxyName = $state('');
	let displayName = $state('');
	let wildcard = $state('');
	let errorMessage: string | null = $state(null);
	let revokingId: string | null = $state(null);
	/** The one-time token from the create or rotate response, kept only in
	 *  component state: it is shown exactly once and never written to any
	 *  cache or store. `tokenRotated` only changes the framing sentence. */
	let createdToken: string | null = $state(null);
	let createdName = $state('');
	let tokenRotated = $state(false);

	let editTarget: WorkspaceProxy | null = $state(null);
	let editOpen = $state(false);
	let editDisplayName = $state('');
	let editIcon = $state('');
	let editWildcard = $state('');
	let editTtl = $state('');
	let editRegion = $state('');
	let editError: string | null = $state(null);
	let savingEdit = $state(false);

	let rotateTarget: WorkspaceProxy | null = $state(null);
	let rotateOpen = $state(false);
	let rotateError: string | null = $state(null);
	let rotating = $state(false);

	const proxyList = $derived(proxies.data ?? []);

	const statusLabels: Record<WorkspaceProxy['status'], string> = {
		connected: 'Connected',
		unhealthy: 'Unhealthy (heartbeats lapsed)',
		deregistered: 'Deregistered',
		offline: 'Offline (never registered)',
		unknown: 'Unknown',
	};

	async function submit(event: FormSubmitEvent): Promise<void> {
		event.preventDefault();
		if (!proxyName.trim() || createProxy.isPending) return;
		errorMessage = null;
		try {
			const created = await createProxy.mutateAsync();
			createdToken = created.token;
			createdName = created.proxy.name;
			tokenRotated = false;
			proxyName = '';
			displayName = '';
			wildcard = '';
			await queryClient.invalidateQueries({ queryKey: PROXIES_QUERY_KEY });
		} catch (err) {
			errorMessage =
				err instanceof ApiError ? err.message : 'Could not create the workspace proxy.';
		}
	}

	async function revoke(id: string, name: string): Promise<void> {
		if (revokingId) return;
		if (
			!window.confirm(
				`Delete proxy "${name}"? Its token is revoked immediately and running proxies stop working.`
			)
		) {
			return;
		}
		revokingId = id;
		try {
			await deleteWorkspaceProxy(id);
			toast.success(`Proxy "${name}" deleted`);
			await queryClient.invalidateQueries({ queryKey: PROXIES_QUERY_KEY });
		} catch (err) {
			toast.error(err instanceof ApiError ? err.message : 'Could not delete the workspace proxy.');
		} finally {
			revokingId = null;
		}
	}

	function errorText(err: unknown, fallback: string): string {
		if (!(err instanceof ApiError)) return fallback;
		const fields = (err.validations ?? []).map((v) => `${v.field}: ${v.detail}`).join('; ');
		return fields ? `${err.message} (${fields})` : err.message;
	}

	function openEdit(proxy: WorkspaceProxy): void {
		editTarget = proxy;
		editDisplayName = proxy.display_name;
		editIcon = proxy.icon;
		editWildcard = proxy.wildcard_hostname;
		editTtl = String(proxy.heartbeat_ttl_seconds);
		editRegion = String(proxy.region_id);
		editError = null;
		editOpen = true;
	}

	/** Build the PATCH body from changed fields only: absent fields keep
	 *  their stored values server-side, so an unchanged field must not be
	 *  sent at all (and an empty edit of a set wildcard is an explicit
	 *  clear, which is a change). */
	function editChanges(target: WorkspaceProxy): UpdateWorkspaceProxyRequest | null {
		const body: UpdateWorkspaceProxyRequest = {};
		if (editDisplayName.trim() !== target.display_name) body.display_name = editDisplayName.trim();
		if (editIcon.trim() !== target.icon) body.icon = editIcon.trim();
		if (editWildcard.trim() !== target.wildcard_hostname) {
			body.wildcard_hostname = editWildcard.trim();
		}
		const ttl = Number(editTtl);
		if (editTtl.trim() !== '' && Number.isInteger(ttl) && ttl !== target.heartbeat_ttl_seconds) {
			body.heartbeat_ttl_seconds = ttl;
		}
		const region = Number(editRegion);
		if (editRegion.trim() !== '' && Number.isInteger(region) && region !== target.region_id) {
			body.region_id = region;
		}
		return Object.keys(body).length > 0 ? body : null;
	}

	async function submitEdit(event: FormSubmitEvent): Promise<void> {
		event.preventDefault();
		const target = editTarget;
		if (!target || savingEdit) return;
		const body = editChanges(target);
		if (!body) {
			editError = 'Nothing to save — no field changed.';
			return;
		}
		savingEdit = true;
		editError = null;
		try {
			await updateWorkspaceProxy(target.id, body);
			toast.success(`Proxy "${target.name}" updated`);
			editOpen = false;
			editTarget = null;
			await queryClient.invalidateQueries({ queryKey: PROXIES_QUERY_KEY });
		} catch (err) {
			editError = errorText(err, 'Could not update the workspace proxy.');
		} finally {
			savingEdit = false;
		}
	}

	function openRotate(proxy: WorkspaceProxy): void {
		rotateTarget = proxy;
		rotateError = null;
		rotateOpen = true;
	}

	/** Rotation is an explicit, confirmed verb: the server revokes the old
	 *  credential in the same transaction that commits the new one, so the
	 *  running edge must be re-keyed before its next heartbeat. */
	async function confirmRotate(): Promise<void> {
		const target = rotateTarget;
		if (!target || rotating) return;
		rotating = true;
		rotateError = null;
		try {
			const rotated = await rotateWorkspaceProxyToken(target.id);
			if (rotated.token) {
				createdToken = rotated.token;
				createdName = target.name;
				tokenRotated = true;
			}
			rotateOpen = false;
			rotateTarget = null;
			toast.success(`Token rotated for "${target.name}" — the old token is revoked`);
			await queryClient.invalidateQueries({ queryKey: PROXIES_QUERY_KEY });
		} catch (err) {
			rotateError = errorText(err, 'Could not rotate the workspace proxy token.');
		} finally {
			rotating = false;
		}
	}

	function copyToken(): void {
		if (!createdToken || !navigator.clipboard) {
			toast.info('Select the token text to copy it manually.');
			return;
		}
		void navigator.clipboard.writeText(createdToken).then(
			() => toast.success('Token copied'),
			() => toast.info('Select the token text to copy it manually.')
		);
	}

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<div class="mb-6 flex flex-wrap items-start justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Workspace proxies</h1>
		<p class="text-content-muted text-sm">
			Self-hosted relay regions. Each proxy is a region in the mesh: you run the edge process, the
			control plane routes workspace connections to it while its heartbeats stay fresh.
		</p>
	</div>
	<Button variant="outline" loading={proxies.isFetching} onclick={() => void proxies.refetch()}>
		Refresh
	</Button>
</div>

{#if createdToken}
	<Card class="mb-6 max-w-3xl p-5">
		<h2 class="text-content text-sm font-semibold">
			{tokenRotated
				? `New registration token for "${createdName}" (rotation complete)`
				: `Proxy "${createdName}" created`}
		</h2>
		<p class="text-content-muted mt-2 text-sm">
			Copy this registration token now. It is shown once, stored only as a hash, and cannot be
			retrieved later — deleting the proxy revokes it.
			{#if tokenRotated}
				The previous token was revoked when this one was issued; update the edge process and restart
				it with the new token.
			{/if}
			Start the edge with it:
		</p>
		<pre
			class="border-line bg-surface text-content font-code mt-3 overflow-x-auto rounded-md border p-3 text-xs">echo '&lt;token&gt;' | libredev edge run \
  --url https://control.example \
  --advertise-host relay.example.com \
  --token-trust-file /etc/libredev/relay-trust.json \
  --token-stdin</pre>
		<div class="mt-3 flex gap-2">
			<input
				class="border-line bg-surface text-content font-code w-full rounded-md border px-3 py-2 text-xs"
				readonly
				value={createdToken}
				onfocus={(event) => event.currentTarget.select()}
			/>
			<Button variant="outline" onclick={copyToken}>Copy</Button>
		</div>
		<div class="mt-4">
			<Button
				variant="outline"
				onclick={() => {
					createdToken = null;
					createdName = '';
					tokenRotated = false;
				}}
			>
				Done
			</Button>
		</div>
	</Card>
{/if}

<Card class="mb-6 max-w-3xl p-5">
	<form class="flex flex-col gap-4" onsubmit={submit}>
		<div class="flex flex-wrap items-end gap-3">
			<label class="flex min-w-48 flex-1 flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Proxy name</span>
				<Input placeholder="eu-west" bind:value={proxyName} autocomplete="off" />
			</label>
			<label class="flex min-w-48 flex-1 flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Display name (optional)</span>
				<Input placeholder="Frankfurt" bind:value={displayName} autocomplete="off" />
			</label>
		</div>
		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Wildcard hostname (optional)</span>
			<Input placeholder="*.apps.example.com" bind:value={wildcard} autocomplete="off" />
			<span class="text-content-faint text-xs">
				Wildcard route host this proxy serves; the edge announces it on registration so workspace
				app URLs resolve through the region.
			</span>
		</label>
		{#if errorMessage}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">{errorMessage}</p>
		{/if}
		<div class="flex justify-end">
			<Button type="submit" loading={createProxy.isPending} disabled={!proxyName.trim()}>
				Create proxy
			</Button>
		</div>
	</form>
</Card>

{#if proxyList.length > 0}
	{#if proxies.isError}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {proxies.error?.message ?? 'Could not refresh workspace proxies.'}
		</p>
	{/if}
	<Table>
		<caption class="sr-only">Workspace proxies</caption>
		<thead>
			<tr>
				<th class={thClass}>Name</th><th class={thClass}>Region</th><th class={thClass}>
					Endpoint
				</th><th class={thClass}> Status </th><th class={thClass}>
					<span class="sr-only">Actions</span>
				</th>
			</tr>
		</thead>
		<tbody>
			{#each proxyList as proxy (proxy.id)}
				<tr>
					<td class={`${tdClass} font-medium`}>{proxy.display_name || proxy.name}</td>
					<td class={`${tdClass} font-code text-content-muted text-xs`}>{proxy.region_id}</td>
					<td class={`${tdClass} font-code max-w-64 truncate text-xs`}>
						{proxy.endpoint_host || '—'}
					</td>
					<td class={`${tdClass} text-sm`}>
						{statusLabels[proxy.status] ?? statusLabels.unknown}
					</td>
					<td class={`${tdClass} text-right`}>
						<div class="flex justify-end gap-2">
							<Button variant="outline" size="sm" onclick={() => openEdit(proxy)}>Edit</Button>
							<Button variant="outline" size="sm" onclick={() => openRotate(proxy)}>
								Rotate token
							</Button>
							<Button
								variant="destructive"
								size="sm"
								loading={revokingId === proxy.id}
								onclick={() => void revoke(proxy.id, proxy.name)}
							>
								Delete
							</Button>
						</div>
					</td>
				</tr>
			{/each}
		</tbody>
	</Table>
{:else if proxies.isPending}
	<p class="text-content-muted text-sm" role="status">Loading workspace proxies…</p>
{:else if proxies.isError}
	<EmptyState
		title="Workspace proxies unavailable"
		description={proxies.error?.message ?? 'Could not load workspace proxies.'}
	>
		<Button variant="outline" onclick={() => void proxies.refetch()}>Try again</Button>
	</EmptyState>
{:else}
	<EmptyState
		title="No workspace proxies"
		description="No self-hosted proxies have been created. Create one above, then run `libredev edge run` with its token to bring the region up."
	/>
{/if}

<Dialog
	bind:open={editOpen}
	title={editTarget ? `Edit proxy "${editTarget.name}"` : 'Edit proxy'}
	description="Only changed fields are sent. The name and the endpoint facts announced by the edge process are fixed; rotate the token from the row action."
>
	<form class="flex flex-col gap-4" onsubmit={submitEdit}>
		<label class="flex flex-col gap-1.5">
			<span class="text-content-muted">Display name</span>
			<Input bind:value={editDisplayName} autocomplete="off" placeholder="Frankfurt" />
		</label>
		<label class="flex flex-col gap-1.5">
			<span class="text-content-muted">Icon path</span>
			<Input bind:value={editIcon} autocomplete="off" placeholder="/icons/eu-west.png" />
			<span class="text-content-faint text-xs">Must start with “/”; leave empty to clear.</span>
		</label>
		<label class="flex flex-col gap-1.5">
			<span class="text-content-muted">Wildcard hostname</span>
			<Input bind:value={editWildcard} autocomplete="off" placeholder="*.apps.example.com" />
			<span class="text-content-faint text-xs">
				Host suffix, e.g. “*.apps.example.com”; leave empty to clear.
			</span>
		</label>
		<div class="flex flex-wrap gap-3">
			<label class="flex min-w-40 flex-1 flex-col gap-1.5">
				<span class="text-content-muted">Heartbeat TTL (seconds)</span>
				<Input type="number" min="10" max="3600" bind:value={editTtl} />
			</label>
			<label class="flex min-w-40 flex-1 flex-col gap-1.5">
				<span class="text-content-muted">Region id</span>
				<Input type="number" min="2" bind:value={editRegion} />
				<span class="text-content-faint text-xs">
					At least 2; must not be taken by another proxy.
				</span>
			</label>
		</div>
		{#if editError}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">{editError}</p>
		{/if}
		<div class="flex justify-end gap-2">
			<Button type="button" variant="outline" onclick={() => (editOpen = false)}>Cancel</Button>
			<Button type="submit" loading={savingEdit}>Save changes</Button>
		</div>
	</form>
</Dialog>

<Dialog
	bind:open={rotateOpen}
	title={rotateTarget ? `Rotate token for "${rotateTarget.name}"` : 'Rotate token'}
	description="The current token stops working the moment the rotation commits, and the new one is shown only once."
>
	<p>
		Running edge processes using the old token will fail their next heartbeat until they are
		re-keyed with the new token. This cannot be undone.
	</p>
	{#if rotateError}
		<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{rotateError}</p>
	{/if}
	{#snippet footer()}
		<Button variant="outline" onclick={() => (rotateOpen = false)}>Cancel</Button>
		<Button variant="destructive" loading={rotating} onclick={() => void confirmRotate()}>
			Rotate token
		</Button>
	{/snippet}
</Dialog>
