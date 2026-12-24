<script lang="ts">
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { untrack } from 'svelte';
	import { page } from '$app/stores';
	import type { User } from '$lib/api/types.gen';
	import { ApiError, type Validation } from '$lib/api/client';
	import {
		USER_SECRET_IMPORT_MAX_BYTES,
		createUserSecret,
		deleteUserSecret,
		getUserSecretCapabilities,
		importUserSecrets,
		inferUserSecretImportFormat,
		listUserSecrets,
		summarizeUserSecretImport,
		updateUserSecret,
		type UserSecret,
		type UserSecretImportFormat,
		type UserSecretImportSummary,
	} from '$lib/api/secrets';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { toast } from '$lib/toast';

	const me = $derived($page.data.me as User | null | undefined);
	let organizationChoice = $state('');
	const organizationId = $derived(organizationChoice || me?.organization_ids[0] || '');
	const queryClient = useQueryClient();
	const secrets = createQuery(() => ({
		queryKey: ['user-secrets', organizationId],
		queryFn: () => listUserSecrets(organizationId),
		enabled: organizationId.length > 0,
	}));
	const capabilities = createQuery(() => ({
		queryKey: ['user-secret-capabilities'],
		queryFn: getUserSecretCapabilities,
	}));

	let formOpen = $state(false);
	let editingName = $state<string | null>(null);
	let editingFilePath = $state('');
	let formName = $state('');
	let formDescription = $state('');
	let formValue = $state('');
	let formEnvName = $state('');
	let formFilePath = $state('');
	let formEnabled = $state(true);
	let formError = $state<string | null>(null);
	let saving = $state(false);
	let busyName = $state<string | null>(null);

	let importOpen = $state(false);
	let importFileInput = $state<HTMLInputElement>();
	let importFile = $state<File | null>(null);
	let importContent = $state('');
	let importFormatChoice = $state<'auto' | UserSecretImportFormat>('auto');
	let importSelection = 0;
	let importOperation = 0;
	let importing = $state(false);
	let importError = $state<string | null>(null);
	let importValidations = $state<Validation[]>([]);
	let importSummary = $state<UserSecretImportSummary | null>(null);

	const fileDeliveryEnabled = $derived(capabilities.data?.file_path_delivery_enabled ?? true);

	function errorMessage(error: unknown, fallback: string): string {
		if (error instanceof ApiError) {
			const validation = error.validations?.[0];
			return validation ? `${error.message}: ${validation.detail}` : error.message;
		}
		return fallback;
	}

	function clearImportPlaintext(): void {
		// Invalidate a read which may still be settling, and drop both the File
		// handle and its decoded contents as well as the native input value.
		importSelection += 1;
		importFile = null;
		importContent = '';
		if (importFileInput) importFileInput.value = '';
	}

	function resetImport(): void {
		clearImportPlaintext();
		importFormatChoice = 'auto';
		importError = null;
		importValidations = [];
		importSummary = null;
	}

	function openImport(): void {
		resetImport();
		importOpen = true;
	}

	function closeImport(): void {
		importOperation += 1;
		importing = false;
		importOpen = false;
		resetImport();
	}

	// The shared Dialog also closes on Escape and backdrop clicks. Clear
	// plaintext on every one of those paths, not just the explicit Cancel button.
	$effect(() => {
		if (!importOpen) {
			untrack(() => {
				importOperation += 1;
				importing = false;
				clearImportPlaintext();
			});
		}
	});

	function selectedImportFormat(): UserSecretImportFormat | null {
		if (importFormatChoice !== 'auto') return importFormatChoice;
		return importFile ? inferUserSecretImportFormat(importFile.name) : null;
	}

	async function selectImportFile(event: Event): Promise<void> {
		const input = event.currentTarget as HTMLInputElement;
		const file = input.files?.[0] ?? null;
		const selection = ++importSelection;
		importFile = file;
		importContent = '';
		importError = null;
		importValidations = [];
		importSummary = null;
		if (!file) {
			clearImportPlaintext();
			return;
		}
		if (file.size > USER_SECRET_IMPORT_MAX_BYTES) {
			importError = 'The secrets file exceeds the 1 MiB limit.';
			clearImportPlaintext();
			return;
		}
		try {
			const buffer = await file.arrayBuffer();
			if (selection !== importSelection) return;
			const content = new TextDecoder('utf-8', { fatal: true }).decode(buffer);
			if (selection !== importSelection) return;
			importContent = content;
			if (!selectedImportFormat()) {
				importError = 'Choose env, json, or yaml explicitly for this filename.';
			}
		} catch {
			if (selection !== importSelection) return;
			importError = 'The selected file could not be read as UTF-8.';
			clearImportPlaintext();
		}
	}

	function showImportError(error: unknown): void {
		if (error instanceof ApiError) {
			// ApiError envelopes are defined not to contain secret values. Keep
			// non-API errors generic rather than risking a reflected document.
			importError = error.message || 'The server rejected the secrets import.';
			importValidations = error.validations ?? [];
		} else {
			importError = 'Could not import the secrets file.';
			importValidations = [];
		}
	}

	async function submitImport(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (importing || !organizationId) return;
		importError = null;
		importValidations = [];
		importSummary = null;
		const format = selectedImportFormat();
		if (!importFile || !importContent) {
			importError = 'Choose a non-empty secrets file.';
			return;
		}
		if (!format) {
			importError = 'Choose env, json, or yaml explicitly for this filename.';
			return;
		}
		const content = importContent;
		const organization = organizationId;
		const operation = ++importOperation;
		importing = true;
		// Do not retain plaintext while the request is pending or after it fails.
		clearImportPlaintext();
		let created: UserSecret[] | null = null;
		try {
			created = await importUserSecrets(organization, { format, content });
			if (operation === importOperation) {
				importSummary = summarizeUserSecretImport(created);
			}
		} catch (error) {
			if (operation === importOperation) showImportError(error);
		} finally {
			if (operation === importOperation) {
				importing = false;
				clearImportPlaintext();
			}
		}
		if (operation !== importOperation || !created || !importSummary) return;
		try {
			await queryClient.invalidateQueries({ queryKey: ['user-secrets', organization] });
		} catch {
			toast.error('Secrets were imported, but the list could not be refreshed.');
		}
		if (operation === importOperation) {
			toast.success(
				`Imported ${importSummary.created} secret${importSummary.created === 1 ? '' : 's'}`
			);
		}
	}

	function resetForm(): void {
		editingName = null;
		editingFilePath = '';
		formName = '';
		formDescription = '';
		formValue = '';
		formEnvName = '';
		formFilePath = '';
		formEnabled = true;
		formError = null;
	}

	function openCreate(): void {
		resetForm();
		formOpen = true;
	}

	function openEdit(secret: UserSecret): void {
		editingName = secret.name;
		editingFilePath = secret.file_path;
		formName = secret.name;
		formDescription = secret.description;
		formValue = '';
		formEnvName = secret.env_name;
		formFilePath = secret.file_path;
		formEnabled = secret.enabled;
		formError = null;
		formOpen = true;
	}

	async function refresh(): Promise<void> {
		await queryClient.invalidateQueries({ queryKey: ['user-secrets', organizationId] });
	}

	async function submit(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (saving || !organizationId) return;
		formError = null;
		const name = formName;
		if (!name || name !== name.trim()) {
			formError = 'Name is required and cannot have leading or trailing whitespace.';
			return;
		}
		if (!editingName && !formValue) {
			formError = 'A secret value is required.';
			return;
		}
		// Create defaults the env target to the name, matching the CLI. Edit
		// preserves exact empty values so targets can be cleared while disabled.
		const envName = editingName ? formEnvName : formEnvName || (!formFilePath ? name : '');
		if (formEnabled && !envName && !formFilePath) {
			formError = 'Enabled secrets need an environment variable or file path, or must be disabled.';
			return;
		}
		const filePathChanged = formFilePath !== (editingName ? editingFilePath : '');
		if (!fileDeliveryEnabled && formFilePath && filePathChanged) {
			formError = 'File path delivery is disabled by this deployment.';
			return;
		}

		saving = true;
		const wasEditing = editingName !== null;
		try {
			if (editingName) {
				await updateUserSecret(organizationId, editingName, {
					description: formDescription,
					...(formValue ? { value: formValue } : {}),
					env_name: envName,
					file_path: formFilePath,
					enabled: formEnabled,
				});
			} else {
				await createUserSecret(organizationId, {
					name,
					description: formDescription,
					value: formValue,
					env_name: envName,
					file_path: formFilePath,
					enabled: formEnabled,
				});
			}
			formValue = '';
			formOpen = false;
			resetForm();
			await refresh();
			toast.success(wasEditing ? 'Secret updated' : 'Secret created');
		} catch (error) {
			formError = errorMessage(error, 'Could not save the secret.');
		} finally {
			saving = false;
		}
	}

	async function toggleSecret(secret: UserSecret): Promise<void> {
		busyName = secret.name;
		try {
			await updateUserSecret(organizationId, secret.name, { enabled: !secret.enabled });
			await refresh();
			toast.success(secret.enabled ? 'Secret disabled' : 'Secret enabled');
		} catch (error) {
			toast.error(errorMessage(error, 'Could not change secret delivery.'));
		} finally {
			busyName = null;
		}
	}

	async function removeSecret(secret: UserSecret): Promise<void> {
		if (!window.confirm(`Delete secret ${secret.name}? This cannot be undone.`)) return;
		busyName = secret.name;
		try {
			await deleteUserSecret(organizationId, secret.name);
			await refresh();
			toast.success('Secret deleted');
		} catch (error) {
			toast.error(errorMessage(error, 'Could not delete the secret.'));
		} finally {
			busyName = null;
		}
	}
</script>

<div class="mb-6 flex items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Secrets</h1>
		<p class="text-content-muted text-sm">
			Encrypted credentials for your workspaces. Values are write-only and never shown again.
		</p>
	</div>
	<div class="flex gap-2">
		<Button variant="outline" onclick={openImport} disabled={!organizationId || importing}>
			Import secrets
		</Button>
		<Button onclick={openCreate} disabled={!organizationId}>Create secret</Button>
	</div>
</div>

{#if !organizationId}
	<EmptyState
		title="Organization required"
		description="Join an organization before managing user secrets."
	/>
{:else}
	{#if me && me.organization_ids.length > 1}
		<label class="mb-4 flex max-w-md flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Organization</span>
			<select
				class="border-line bg-surface text-content h-9 rounded-md border px-3"
				value={organizationId}
				onchange={(event) => (organizationChoice = event.currentTarget.value)}
			>
				{#each me.organization_ids as id (id)}
					<option value={id}>{id}</option>
				{/each}
			</select>
		</label>
	{/if}
	{#if !fileDeliveryEnabled}
		<p class="mb-4 text-sm text-[var(--ld-warning)]" role="status">
			File path delivery is disabled by the deployment. Environment targets remain available.
		</p>
	{/if}
	{#if secrets.data && secrets.data.length > 0}
		<Card class="divide-y divide-[var(--ld-border)]">
			{#each secrets.data as secret (secret.id)}
				<div class="flex flex-col gap-3 p-4 text-sm">
					<div class="flex flex-wrap items-center justify-between gap-3">
						<div>
							<span class="text-content font-medium">{secret.name}</span>
							<span
								class={'ml-2 rounded-full px-2 py-0.5 text-xs ' +
									(secret.enabled
										? 'bg-[var(--ld-success)]/10 text-[var(--ld-success)]'
										: 'bg-surface text-content-muted')}
							>
								{secret.enabled ? 'Enabled' : 'Disabled'}
							</span>
						</div>
						<div class="flex gap-2">
							<Button size="sm" variant="outline" onclick={() => openEdit(secret)}>Edit</Button>
							<Button
								size="sm"
								variant="outline"
								loading={busyName === secret.name}
								onclick={() => void toggleSecret(secret)}
							>
								{secret.enabled ? 'Disable' : 'Enable'}
							</Button>
							<Button
								size="sm"
								variant="destructive"
								disabled={busyName === secret.name}
								onclick={() => void removeSecret(secret)}
							>
								Delete
							</Button>
						</div>
					</div>
					{#if secret.description}
						<p class="text-content-muted">{secret.description}</p>
					{/if}
					<div class="text-content-muted flex flex-wrap gap-x-4 gap-y-1 text-xs">
						<span>Env: <code>{secret.env_name || '—'}</code></span>
						<span>File: <code>{secret.file_path || '—'}</code></span>
						<span>Value: <code>••••••••</code> (redacted)</span>
					</div>
				</div>
			{/each}
		</Card>
	{:else if secrets.isPending}
		<p class="text-content-muted text-sm" role="status">Loading secrets…</p>
	{:else if secrets.isError}
		<EmptyState
			title="Secrets unavailable"
			description={secrets.error?.message ?? 'Could not load secrets.'}
		/>
	{:else}
		<EmptyState
			title="No secrets yet"
			description="Create an encrypted value and choose an environment variable or file target."
		/>
	{/if}
{/if}

<Dialog bind:open={formOpen} title={editingName ? `Edit ${editingName}` : 'Create secret'}>
	<form class="flex flex-col gap-4" onsubmit={submit}>
		<label class="flex flex-col gap-1.5">
			<span class="text-content-muted">Name</span>
			<Input
				bind:value={formName}
				required
				readonly={editingName !== null}
				autocomplete="off"
				placeholder="API_KEY"
			/>
		</label>
		<label class="flex flex-col gap-1.5">
			<span class="text-content-muted">Description (optional)</span>
			<Input bind:value={formDescription} autocomplete="off" />
		</label>
		<label class="flex flex-col gap-1.5">
			<span class="text-content-muted">
				{editingName ? 'Replace value (leave blank to keep current value)' : 'Value'}
			</span>
			<Input
				type="password"
				bind:value={formValue}
				required={editingName === null}
				autocomplete="new-password"
			/>
		</label>
		<label class="flex flex-col gap-1.5">
			<span class="text-content-muted">Environment variable</span>
			<Input
				bind:value={formEnvName}
				autocomplete="off"
				placeholder={editingName ? '' : 'Defaults to the secret name'}
			/>
		</label>
		<label class="flex flex-col gap-1.5">
			<span class="text-content-muted">File path</span>
			<Input
				bind:value={formFilePath}
				disabled={!fileDeliveryEnabled && editingName === null}
				autocomplete="off"
				placeholder="~/secrets/credential"
			/>
		</label>
		<label class="text-content flex items-center gap-2">
			<input type="checkbox" bind:checked={formEnabled} />
			<span>Deliver this secret to authorized workspace agents</span>
		</label>
		{#if formError}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
		{/if}
		<div class="flex justify-end gap-2">
			<Button type="button" variant="outline" onclick={() => (formOpen = false)}>Cancel</Button>
			<Button type="submit" loading={saving}>
				{editingName ? 'Save changes' : 'Create secret'}
			</Button>
		</div>
	</form>
</Dialog>

<Dialog
	bind:open={importOpen}
	title="Import secrets"
	description="Import an env, JSON, or YAML document atomically. The server validates the entire file before creating any secrets."
>
	{#if importSummary}
		<div class="flex flex-col gap-3" role="status" aria-live="polite">
			<p class="text-content font-medium">
				Imported {importSummary.created} secret{importSummary.created === 1 ? '' : 's'}.
			</p>
			{#if importSummary.warnings.length > 0}
				<div class="text-sm">
					<p class="font-medium">Warnings</p>
					<ul class="mt-1 list-disc pl-5">
						{#each importSummary.warnings as name (name)}
							<li>{name} has no environment variable target.</li>
						{/each}
					</ul>
				</div>
			{/if}
		</div>
		<div class="mt-6 flex justify-end">
			<Button onclick={closeImport}>Done</Button>
		</div>
	{:else}
		<form class="flex flex-col gap-4" onsubmit={submitImport} aria-busy={importing}>
			<div class="flex flex-col gap-1.5">
				<label class="text-content-muted" for="secret-import-file">Secrets file</label>
				<input
					id="secret-import-file"
					type="file"
					accept=".env,.json,.yaml,.yml"
					bind:this={importFileInput}
					onchange={selectImportFile}
					disabled={importing}
					aria-describedby={importError
						? 'secret-import-file-help secret-import-error'
						: 'secret-import-file-help'}
					aria-invalid={importError ? 'true' : undefined}
					class="border-line bg-surface text-content block w-full rounded-md border px-3 py-2 text-sm"
				/>
				<p id="secret-import-file-help" class="text-xs">
					.env, .json, .yaml, and .yml are inferred automatically. Maximum size: 1 MiB.
				</p>
			</div>
			<label class="flex flex-col gap-1.5" for="secret-import-format">
				<span class="text-content-muted">Input format</span>
				<select
					id="secret-import-format"
					bind:value={importFormatChoice}
					disabled={importing}
					onchange={() => {
						importError = null;
						importValidations = [];
					}}
					class="border-line bg-surface text-content h-9 rounded-md border px-3"
				>
					<option value="auto">Infer from filename</option>
					<option value="env">env</option>
					<option value="json">json</option>
					<option value="yaml">yaml</option>
				</select>
			</label>
			{#if importing}
				<p class="text-content-muted text-sm" role="status" aria-live="polite">
					Importing secrets… The file has been cleared from this page.
				</p>
			{/if}
			{#if importError}
				<div
					id="secret-import-error"
					class="text-sm text-[var(--ld-danger)]"
					role="alert"
					aria-live="assertive"
				>
					<p>{importError}</p>
					{#if importValidations.length > 0}
						<ul class="mt-1 list-disc pl-5">
							{#each importValidations as validation, index (index)}
								<li><strong>{validation.field}</strong>: {validation.detail}</li>
							{/each}
						</ul>
					{/if}
				</div>
			{/if}
			<div class="flex justify-end gap-2">
				<Button type="button" variant="outline" onclick={closeImport}>Cancel</Button>
				<Button type="submit" loading={importing}>Import secrets</Button>
			</div>
		</form>
	{/if}
</Dialog>
