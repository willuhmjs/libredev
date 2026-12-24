<script lang="ts">
	import { page } from '$app/stores';
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import type { User } from '$lib/api/types.gen';
	import type { OAuth2ClientApp, OAuth2ClientSecretMetadata } from '$lib/api/oauth2-apps';
	import { ApiError } from '$lib/api/client';
	import { scopeCatalogQueryOptions } from '$lib/api/queries/auth';
	import {
		oauth2AppsKeys,
		oauth2ClientsQueryOptions,
		oauth2ClientSecretsQueryOptions,
		createOAuth2ClientMutationOptions,
		deleteOAuth2ClientMutationOptions,
		retireOAuth2ClientSecretMutationOptions,
		rotateOAuth2SecretMutationOptions,
		updateOAuth2ClientMutationOptions,
	} from '$lib/api/queries/oauth2-apps';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import ScopePicker from '$lib/components/scope-picker.svelte';
	import { useOrganizationContext } from '$lib/organization-context.svelte';
	import { toast } from '$lib/toast';

	// Client reads are visible to organization members and site owners. Mutations
	// additionally require `oauth2_app:manage` and an RBAC `Allow` on the
	// organization's `oauth2_app` resource (an organization administrative grant
	// or the site-owner wildcard). The list query is the read gate; every mutation
	// is re-checked server-side.
	const context = useOrganizationContext($page.data.me as User | null | undefined);
	const organizationId = $derived(context.organizationId);
	const queryClient = useQueryClient();

	const clients = createQuery(() => oauth2ClientsQueryOptions(organizationId));
	const scopeCatalog = createQuery(() => scopeCatalogQueryOptions());
	const createClient = createMutation(() => createOAuth2ClientMutationOptions(organizationId));
	const patchClient = createMutation(() => updateOAuth2ClientMutationOptions(organizationId));
	const removeClient = createMutation(() => deleteOAuth2ClientMutationOptions(organizationId));
	const rotateClient = createMutation(() => rotateOAuth2SecretMutationOptions(organizationId));
	const retireCredential = createMutation(() =>
		retireOAuth2ClientSecretMutationOptions(organizationId)
	);

	// Credential inventory: one client's secrets panel can be open at a time.
	// Empty id disables the query (no request while every panel is closed).
	let secretsFor = $state<string | null>(null);
	const clientSecrets = createQuery(() =>
		oauth2ClientSecretsQueryOptions(organizationId, secretsFor ?? '')
	);
	let retiring: { client: OAuth2ClientApp; secret: OAuth2ClientSecretMetadata } | null =
		$state(null);
	let retireSecretOpen = $state(false);

	const CLIENTS_KEY = $derived(oauth2AppsKeys.clients(organizationId));
	function refresh(): Promise<unknown> {
		// Grants die with a deleted client, so keep the user surface honest too.
		return Promise.all([
			queryClient.invalidateQueries({ queryKey: CLIENTS_KEY }),
			queryClient.invalidateQueries({ queryKey: ['oauth2-apps', 'grants'] }),
			queryClient.invalidateQueries({ queryKey: ['oauth2-apps', 'secrets'] }),
		]);
	}

	interface FormState {
		name: string;
		icon: string;
		clientType: 'confidential' | 'public';
		redirectUris: string;
		scopes: string[];
	}

	const BLANK: FormState = {
		name: '',
		icon: '',
		clientType: 'confidential',
		redirectUris: '',
		scopes: [],
	};

	let form = $state<FormState>({ ...BLANK });
	let createOpen = $state(false);
	let editing: OAuth2ClientApp | null = $state(null);
	let editOpen = $state(false);
	let deleting: OAuth2ClientApp | null = $state(null);
	let deleteOpen = $state(false);
	let rotating: OAuth2ClientApp | null = $state(null);
	let rotateOpen = $state(false);
	let revealedSecret = $state<string | null>(null);
	let formError = $state<string | null>(null);

	/**
	 * Picker entries: the canonical catalog plus, while editing, any scope
	 * already stored on the application that the current catalog does not
	 * list — never silently dropped, so an edit cannot lose an old grant the
	 * operator did not review.
	 */
	const scopeEntries = $derived.by(() => {
		const base = scopeCatalog.data ?? [];
		const known = new Set(base.map((entry) => entry.name));
		const extras = (editing?.scopes ?? [])
			.filter((name) => !known.has(name))
			.map((name) => ({
				name,
				description: 'Stored on this application; not in the current mintable catalog.',
			}));
		return [...base, ...extras];
	});

	function lines(value: string): string[] {
		return value
			.split('\n')
			.map((line) => line.trim())
			.filter(Boolean);
	}

	function formProblem(state: FormState): string | null {
		const uris = lines(state.redirectUris);
		if (uris.length === 0) return 'At least one redirect URI is required.';
		for (const uri of uris) {
			let parsed: URL;
			try {
				parsed = new URL(uri);
			} catch {
				return `“${uri}” is not a valid URI.`;
			}
			if (parsed.hash) return `“${uri}” must not carry a fragment.`;
			const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname);
			if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && loopback)) {
				return `“${uri}” must be https (or http loopback).`;
			}
		}
		if (!state.name.trim()) return 'A client name is required.';
		return null;
	}

	function errorMessage(err: unknown, fallback: string): string {
		return err instanceof ApiError ? err.message : fallback;
	}

	function openCreate(): void {
		form = { ...BLANK };
		formError = null;
		revealedSecret = null;
		createOpen = true;
	}

	function openEdit(client: OAuth2ClientApp): void {
		form = {
			name: client.name,
			icon: client.icon,
			clientType: client.client_type,
			redirectUris: client.redirect_uris.join('\n'),
			scopes: [...client.scopes],
		};
		formError = null;
		editing = client;
		editOpen = true;
	}

	async function submitCreate(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		const problem = formProblem(form);
		if (problem || createClient.isPending) {
			formError = problem;
			return;
		}
		formError = null;
		try {
			const created = await createClient.mutateAsync({
				name: form.name.trim(),
				icon: form.icon.trim(),
				client_type: form.clientType,
				redirect_uris: lines(form.redirectUris),
				scopes: [...form.scopes],
			});
			await refresh();
			createOpen = false;
			if (created.client_secret) {
				revealedSecret = created.client_secret;
				rotating = { ...created };
				rotateOpen = true;
			}
			toast.success(`Created ${created.name}`);
		} catch (err) {
			formError = errorMessage(err, 'Could not create the application.');
		}
	}

	async function submitEdit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (!editing) return;
		const problem = formProblem(form);
		if (problem || patchClient.isPending) {
			formError = problem;
			return;
		}
		formError = null;
		try {
			await patchClient.mutateAsync({
				clientId: editing.client_id,
				input: {
					name: form.name.trim(),
					icon: form.icon.trim(),
					redirect_uris: lines(form.redirectUris),
					grant_types: editing.grant_types,
					scopes: [...form.scopes],
				},
			});
			await refresh();
			editOpen = false;
			toast.success(`Updated ${form.name.trim()}`);
		} catch (err) {
			formError = errorMessage(err, 'Could not update the application.');
		}
	}

	function openDelete(client: OAuth2ClientApp): void {
		formError = null;
		deleting = client;
		deleteOpen = true;
	}

	async function confirmDelete(): Promise<void> {
		if (!deleting || removeClient.isPending) return;
		formError = null;
		const target = deleting;
		try {
			await removeClient.mutateAsync(target.client_id);
			await refresh();
			toast.success(`Deleted ${target.name}`);
			deleteOpen = false;
			deleting = null;
		} catch (err) {
			formError = errorMessage(err, 'Could not delete the application.');
		}
	}

	function openRotate(client: OAuth2ClientApp): void {
		formError = null;
		revealedSecret = null;
		rotating = client;
		rotateOpen = true;
	}

	async function confirmRotate(): Promise<void> {
		if (!rotating || rotateClient.isPending) return;
		formError = null;
		try {
			const rotated = await rotateClient.mutateAsync(rotating.client_id);
			revealedSecret = rotated.client_secret;
			await refresh();
			toast.success('Replacement secret issued; existing secrets keep working until retired');
		} catch (err) {
			formError = errorMessage(err, 'Could not rotate the secret.');
		}
	}

	function copySecret(): void {
		if (!revealedSecret || !navigator.clipboard) {
			toast.info('Select the secret text to copy it manually.');
			return;
		}
		void navigator.clipboard.writeText(revealedSecret).then(
			() => toast.success('Secret copied'),
			() => toast.info('Select the secret text to copy it manually.')
		);
	}

	/** Toggle the per-client credential inventory (one panel open at a time). */
	function toggleSecrets(client: OAuth2ClientApp): void {
		formError = null;
		secretsFor = secretsFor === client.client_id ? null : client.client_id;
		if (secretsFor) {
			// Re-opening shows fresh last-used timestamps, not the cache.
			void queryClient.invalidateQueries({
				queryKey: oauth2AppsKeys.secrets(organizationId, client.client_id),
			});
		}
	}

	function openRetireSecret(client: OAuth2ClientApp, secret: OAuth2ClientSecretMetadata): void {
		formError = null;
		retiring = { client, secret };
		retireSecretOpen = true;
	}

	async function confirmRetireSecret(): Promise<void> {
		if (!retiring || retireCredential.isPending) return;
		formError = null;
		const target = retiring;
		try {
			await retireCredential.mutateAsync({
				clientId: target.client.client_id,
				secretId: target.secret.id,
			});
			await Promise.all([
				queryClient.invalidateQueries({
					queryKey: oauth2AppsKeys.secrets(organizationId, target.client.client_id),
				}),
				queryClient.invalidateQueries({ queryKey: CLIENTS_KEY }),
				// The retired credential's grants are gone from the user surface.
				queryClient.invalidateQueries({ queryKey: ['oauth2-apps', 'grants'] }),
			]);
			toast.success('Credential retired; tokens issued through it were revoked');
			retireSecretOpen = false;
			retiring = null;
		} catch (err) {
			formError = errorMessage(err, 'Could not retire the credential.');
		}
	}

	function formatTime(value: string | null): string {
		if (!value) return 'never';
		const date = new Date(value);
		return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
	}
</script>

<div class="mb-6 flex items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">OAuth2 applications</h1>
		<p class="text-content-muted text-sm">
			Applications in this organization that may request the authorization-code flow. Deleting an
			application revokes every grant it issued.
		</p>
	</div>
	<Button onclick={openCreate}>New application</Button>
</div>

<QueryState
	pending={clients.isPending}
	error={clients.error}
	hasData={clients.data !== undefined}
	empty={(clients.data?.length ?? 0) === 0}
	loadingText="Loading applications…"
	errorTitle="Applications unavailable"
	notFoundTitle="Applications unavailable"
	notFoundDescription="This organization does not exist or you do not have access to it."
	onRetry={() => void clients.refetch()}
	emptyTitle="No applications yet"
	emptyDescription="Register an application to let it request authorization codes for this organization."
>
	<Card class="divide-y divide-[var(--ld-border)]">
		{#each clients.data ?? [] as client (client.client_id)}
			{@const secretsOpen = secretsFor === client.client_id}
			<div class="flex flex-wrap items-center justify-between gap-4 p-4 text-sm">
				<div class="min-w-0">
					<span class="text-content font-medium">{client.name}</span>
					<p class="font-code text-content-muted mt-0.5 text-xs">{client.client_id}</p>
				</div>
				<span class="text-content-muted">{client.client_type}</span>
				<span class="font-code text-content-muted text-xs">{client.scopes.join(' ')}</span>
				<span class="text-content-muted truncate" title={client.redirect_uris.join('\n')}>
					{client.redirect_uris.length} redirect
					{client.redirect_uris.length === 1 ? 'URI' : 'URIs'}
				</span>
				{#if client.has_secret}
					<span class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs">
						secret set
					</span>
				{/if}
				<div class="flex gap-2">
					{#if client.client_type === 'confidential'}
						<Button size="sm" variant="outline" onclick={() => toggleSecrets(client)}>
							{secretsOpen ? 'Hide secrets' : 'Secrets'}
						</Button>
						<Button size="sm" variant="outline" onclick={() => openRotate(client)}>
							Rotate secret
						</Button>
					{/if}
					<Button size="sm" variant="outline" onclick={() => openEdit(client)}>Edit</Button>
					<Button size="sm" variant="outline" onclick={() => openDelete(client)}>Delete</Button>
				</div>
			</div>
			{#if secretsOpen}
				<!-- Credential inventory: metadata only (masked display + timestamps),
				     newest first. Retiring one row revokes exactly the grants issued
				     through that credential; the others keep working. -->
				<div class="bg-surface-muted/40 px-4 pb-4">
					{#if clientSecrets.isPending}
						<p class="text-content-muted text-xs">Loading credentials…</p>
					{:else if clientSecrets.error}
						<p class="text-sm text-[var(--ld-danger)]" role="alert">
							The credential list could not be loaded.
						</p>
						<Button size="sm" variant="outline" onclick={() => void clientSecrets.refetch()}>
							Retry
						</Button>
					{:else if (clientSecrets.data?.length ?? 0) === 0}
						<p class="text-content-muted text-xs">
							No unexpired credentials. Rotation mints a replacement at any time.
						</p>
					{:else}
						<ul class="flex flex-col gap-2">
							{#each clientSecrets.data ?? [] as secret (secret.id)}
								<li
									class="border-line bg-surface flex flex-wrap items-center justify-between gap-3 rounded-md border px-3 py-2 text-xs"
								>
									<span class="font-code text-content">{secret.display_secret}</span>
									<span class="text-content-muted" title={secret.created_at}>
										Created {formatTime(secret.created_at)}
									</span>
									<span class="text-content-muted" title={secret.last_used_at ?? ''}>
										Last used {formatTime(secret.last_used_at)}
									</span>
									{#if secret.expires_at}
										<span class="text-content-muted" title={secret.expires_at}>
											Expires {formatTime(secret.expires_at)}
										</span>
									{/if}
									<Button
										size="sm"
										variant="outline"
										onclick={() => openRetireSecret(client, secret)}
									>
										Retire
									</Button>
								</li>
							{/each}
						</ul>
					{/if}
				</div>
			{/if}
		{/each}
	</Card>
</QueryState>

<form onsubmit={submitCreate}>
	<Dialog bind:open={createOpen} title="Register an application">
		<div class="flex flex-col gap-4">
			<label class="flex flex-col gap-1.5">
				<span class="text-content-muted">Name</span>
				<Input placeholder="ci-bridge" bind:value={form.name} required autocomplete="off" />
			</label>
			<label class="flex flex-col gap-1.5">
				<span class="text-content-muted">Icon URL (optional)</span>
				<Input placeholder="https://…/icon.png" bind:value={form.icon} autocomplete="off" />
			</label>
			<label class="flex flex-col gap-1.5">
				<span class="text-content-muted">Client type</span>
				<select
					class="border-line bg-surface text-content rounded-md border px-3 py-2 text-sm"
					bind:value={form.clientType}
				>
					<option value="confidential">Confidential (server-side; carries a secret)</option>
					<option value="public">Public (browser/CLI; PKCE required, no secret)</option>
				</select>
			</label>
			<label class="flex flex-col gap-1.5">
				<span class="text-content-muted">Redirect URIs (one per line)</span>
				<textarea
					class="border-line bg-surface text-content font-code min-h-24 rounded-md border px-3 py-2 text-xs"
					placeholder="https://app.example.com/callback"
					bind:value={form.redirectUris}
					required></textarea>
			</label>
			{#if scopeCatalog.isPending}
				<p class="text-content-muted text-sm">Loading scopes…</p>
			{:else if scopeCatalog.error}
				<p class="text-content-muted text-sm" role="alert">
					The scope catalog could not be loaded; the server still validates every scope on save.
				</p>
				<div>
					<Button
						type="button"
						size="sm"
						variant="outline"
						onclick={() => void scopeCatalog.refetch()}
					>
						Retry loading scopes
					</Button>
				</div>
			{:else}
				<ScopePicker
					entries={scopeEntries}
					selected={form.scopes}
					onselected={(next) => (form.scopes = next)}
					idPrefix="oauth2-create-scope"
					legend="Allowed scopes"
				/>
			{/if}
			{#if formError}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
			{/if}
		</div>
		{#snippet footer()}
			<div class="flex justify-end gap-2">
				<Button type="button" variant="outline" onclick={() => (createOpen = false)}>Cancel</Button>
				<Button type="submit" loading={createClient.isPending}>Create</Button>
			</div>
		{/snippet}
	</Dialog>
</form>

<form onsubmit={submitEdit}>
	<Dialog
		bind:open={editOpen}
		title="Edit application"
		description="Client id, type, and grant types are fixed after registration."
	>
		<div class="flex flex-col gap-4">
			<label class="flex flex-col gap-1.5">
				<span class="text-content-muted">Name</span>
				<Input bind:value={form.name} required autocomplete="off" />
			</label>
			<label class="flex flex-col gap-1.5">
				<span class="text-content-muted">Icon URL</span>
				<Input bind:value={form.icon} autocomplete="off" />
			</label>
			<label class="flex flex-col gap-1.5">
				<span class="text-content-muted">Redirect URIs (one per line)</span>
				<textarea
					class="border-line bg-surface text-content font-code min-h-24 rounded-md border px-3 py-2 text-xs"
					bind:value={form.redirectUris}
					required></textarea>
			</label>
			{#if scopeCatalog.isPending}
				<p class="text-content-muted text-sm">Loading scopes…</p>
			{:else if scopeCatalog.error}
				<p class="text-content-muted text-sm" role="alert">
					The scope catalog could not be loaded; the server still validates every scope on save.
				</p>
				<div>
					<Button
						type="button"
						size="sm"
						variant="outline"
						onclick={() => void scopeCatalog.refetch()}
					>
						Retry loading scopes
					</Button>
				</div>
			{:else}
				<ScopePicker
					entries={scopeEntries}
					selected={form.scopes}
					onselected={(next) => (form.scopes = next)}
					idPrefix="oauth2-edit-scope"
					legend="Allowed scopes"
				/>
			{/if}
			{#if formError}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
			{/if}
		</div>
		{#snippet footer()}
			<div class="flex justify-end gap-2">
				<Button type="button" variant="outline" onclick={() => (editOpen = false)}>Cancel</Button>
				<Button type="submit" loading={patchClient.isPending}>Save</Button>
			</div>
		{/snippet}
	</Dialog>
</form>

<Dialog
	bind:open={deleteOpen}
	title="Delete this application?"
	description="Deletion is final for integrators: it revokes every grant (and backing credential) the application ever issued to any user, and outstanding authorization codes with it."
>
	{#if deleting}
		<p class="text-content text-sm font-medium">{deleting.name}</p>
		<p class="font-code text-content-muted mt-1 text-xs">{deleting.client_id}</p>
	{/if}
	{#if formError && deleteOpen}
		<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
	{/if}
	{#snippet footer()}
		<div class="flex justify-end gap-2">
			<Button variant="outline" onclick={() => (deleteOpen = false)}>Cancel</Button>
			<Button loading={removeClient.isPending} onclick={() => void confirmDelete()}>Delete</Button>
		</div>
	{/snippet}
</Dialog>

<Dialog
	bind:open={retireSecretOpen}
	title="Retire this credential?"
	description="Retiring revokes exactly the grants this credential issued (refresh successors included). Tokens minted under the application's other credentials keep working — this is the explicit half of rotate-then-retire."
>
	{#if retiring}
		<p class="font-code text-content text-sm">{retiring.secret.display_secret}</p>
		<p class="text-content-muted mt-1 text-xs">
			Created {formatTime(retiring.secret.created_at)} · Last used
			{formatTime(retiring.secret.last_used_at)}
		</p>
	{/if}
	{#if formError && retireSecretOpen}
		<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
	{/if}
	{#snippet footer()}
		<div class="flex justify-end gap-2">
			<Button variant="outline" onclick={() => (retireSecretOpen = false)}>Cancel</Button>
			<Button
				loading={retireCredential.isPending}
				onclick={() => void confirmRetireSecret()}
			>
				Retire
			</Button>
		</div>
	{/snippet}
</Dialog>

<Dialog
	bind:open={rotateOpen}
	title={revealedSecret ? 'New client secret' : 'Issue a replacement secret?'}
	description={revealedSecret
		? 'Copy this secret now. It is shown once and cannot be retrieved later. The existing secrets keep working until you retire them from the Secrets list.'
		: 'Rotation is additive: a replacement credential is issued while every existing unexpired secret keeps verifying. Update integrations, then retire the old credential once it stops being used (the Secrets list shows last-used times).'}
>
	{#if rotating}
		<p class="text-content text-sm font-medium">{rotating.name}</p>
	{/if}
	{#if revealedSecret}
		<div class="mt-3 flex gap-2">
			<input
				class="border-line bg-surface text-content font-code w-full rounded-md border px-3 py-2 text-xs"
				readonly
				value={revealedSecret}
				onfocus={(event) => event.currentTarget.select()}
			/>
			<Button type="button" variant="outline" onclick={copySecret}>Copy</Button>
		</div>
	{:else if formError}
		<p class="text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
	{/if}
	{#snippet footer()}
		<div class="flex justify-end gap-2">
			<Button variant="outline" onclick={() => (rotateOpen = false)}>
				{revealedSecret ? 'Close' : 'Cancel'}
			</Button>
			{#if !revealedSecret}
				<Button loading={rotateClient.isPending} onclick={() => void confirmRotate()}>
					Rotate
				</Button>
			{/if}
		</div>
	{/snippet}
</Dialog>
