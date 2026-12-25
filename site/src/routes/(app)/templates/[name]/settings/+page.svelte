<script lang="ts">
	import { resolve } from '$app/paths';
	import { goto } from '$app/navigation';
	import { page } from '$app/stores';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import {
		deleteTemplateMutationOptions,
		templateKeys,
		templateScheduleQueryOptions,
		updateTemplateMutationOptions,
	} from '$lib/api/queries/templates';
	import type { User } from '$lib/api/types.gen';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { useTemplateIdentity } from '$lib/template-identity.svelte';
	import {
		buildTemplatePoliciesUpdate,
		cancelJobsLabel,
		POLICY_FIELD_META,
		policyStatusFromSchedule,
		policiesSavedNotice,
		POLICY_MS_FIELDS,
		templatePoliciesForm,
		type TemplatePoliciesForm,
	} from '$lib/template-policies';
	import {
		buildTemplateUpdate,
		isTemplateWorkspaceConflict,
		portShareCapExplanation,
		templateDeleteConfirmationMatches,
		templateSettingsForm,
		type TemplateSettingsForm,
	} from '$lib/template-settings';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const identity = useTemplateIdentity($page.data.me as User | null | undefined);
	// Settings always read and PATCH the RESOLVED row: strict
	// organization-scoped resolution means the update/delete mutations below
	// can never target a same-named template in another organization.
	const template = reactiveQuery(() => identity.byName());
	const templateId = $derived(template.data?.id);
	const queryClient = useQueryClient();
	const save = createMutation(() => updateTemplateMutationOptions(templateId));
	const remove = createMutation(() => deleteTemplateMutationOptions(templateId));
	// Lifecycle-policy card: same PATCH contract, separate mutation so its
	// pending/success/error states never couple to the general form.
	const savePolicies = createMutation(() => updateTemplateMutationOptions(templateId));
	const schedule = reactiveQuery(() => templateScheduleQueryOptions(templateId));

	let loadedId = $state<string | null>(null);
	let form = $state<TemplateSettingsForm>({
		name: '',
		display_name: '',
		description: '',
		icon: '',
		deprecation_message: '',
		allow_renames: false,
		max_port_share_level: 'owner',
	});
	let formError = $state<string | null>(null);
	let successMessage = $state<string | null>(null);

	let policiesLoadedId = $state<string | null>(null);
	let policyForm = $state<TemplatePoliciesForm>({
		failure_ttl_ms: '',
		dormant_after_ms: '',
		auto_delete_when_dormant_ms: '',
		activity_bump_ms: '',
		allow_user_cancel_jobs: true,
	});
	let policyError = $state<string | null>(null);
	let policySuccess = $state<string | null>(null);

	// Query data arrives after the first render. Initialize once per template
	// so background refetches never clobber dirty form state.
	$effect(() => {
		const record = template.data;
		if (record && loadedId !== record.id) {
			loadedId = record.id;
			form = templateSettingsForm(record);
			formError = null;
			successMessage = null;
		}
		if (record && policiesLoadedId !== record.id) {
			policiesLoadedId = record.id;
			policyForm = templatePoliciesForm(record);
			policyError = null;
			policySuccess = null;
		}
	});

	const renaming = $derived(Boolean(template.data && form.name.trim() !== template.data.name));
	const dirty = $derived.by(() => {
		const record = template.data;
		if (!record) return false;
		try {
			return buildTemplateUpdate(form, record) !== null;
		} catch {
			// Invalid rename: still dirty — the submit handler reports the reason.
			return true;
		}
	});
	const canSave = $derived(dirty && !save.isPending);
	const saveError = $derived(
		save.error instanceof ApiError
			? save.error.validations
					?.map((validation) => `${validation.field}: ${validation.detail}`)
					.join('; ') || save.error.message
			: save.error instanceof Error
				? save.error.message
				: null
	);

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		const record = template.data;
		if (!record) return;
		formError = null;
		successMessage = null;
		let patch;
		try {
			patch = buildTemplateUpdate(form, record);
		} catch (error) {
			formError = error instanceof Error ? error.message : 'Invalid template settings.';
			return;
		}
		if (!patch) {
			formError = 'No changes to save.';
			return;
		}
		try {
			const updated = await save.mutateAsync(patch);
			form = templateSettingsForm(updated);
			successMessage = renaming ? `Template renamed to ${updated.name}.` : 'Settings saved.';
			await queryClient.invalidateQueries({ queryKey: templateKeys.all });
			if (renaming) {
				// The route is name-based; follow the rename with the same
				// organization identity so links stay live and stay scoped.
				// eslint-disable-next-line svelte/no-navigation-without-resolve -- resolved path with identity query appended
				await goto(
					identity.withIdentity(
						resolve('/(app)/templates/[name]/settings', { name: updated.name })
					)
				);
			}
		} catch {
			// Surfaced inline through `saveError`.
		}
	}

	const policiesDirty = $derived.by(() => {
		const record = template.data;
		if (!record) return false;
		try {
			return buildTemplatePoliciesUpdate(policyForm, record) !== null;
		} catch {
			// Invalid milliseconds input: still dirty — submit reports the reason.
			return true;
		}
	});
	const canSavePolicies = $derived(policiesDirty && !savePolicies.isPending);
	const policySaveError = $derived(
		savePolicies.error instanceof ApiError
			? savePolicies.error.validations
					?.map((validation) => `${validation.field}: ${validation.detail}`)
					.join('; ') || savePolicies.error.message
			: savePolicies.error instanceof Error
				? savePolicies.error.message
				: null
	);
	const policyStatusRows = $derived(
		schedule.data ? policyStatusFromSchedule(schedule.data) : []
	);

	async function submitPolicies(event: FormSubmitEvent) {
		event.preventDefault();
		const record = template.data;
		if (!record) return;
		policyError = null;
		policySuccess = null;
		let patch;
		try {
			patch = buildTemplatePoliciesUpdate(policyForm, record);
		} catch (error) {
			policyError = error instanceof Error ? error.message : 'Invalid lifecycle policies.';
			return;
		}
		if (!patch) {
			policyError = 'No changes to save.';
			return;
		}
		try {
			const updated = await savePolicies.mutateAsync(patch);
			policyForm = templatePoliciesForm(updated);
			policySuccess = policiesSavedNotice();
			// One invalidation refreshes the row, this card, and the schedule
			// view (its key lives under `templateKeys.all`).
			await queryClient.invalidateQueries({ queryKey: templateKeys.all });
		} catch {
			// Surfaced inline through `policySaveError`.
		}
	}

	// Deletion is irreversible for the template, so one click never mutates:
	// the dialog demands the exact name. A 409 keeps the dialog open with the
	// live-workspace list plus an explicit force escape hatch.
	let deleteOpen = $state(false);
	let deleteName = $state('');
	let forcedDelete = $state(false);
	const deleteConfirmed = $derived(
		templateDeleteConfirmationMatches(deleteName, template.data?.name)
	);
	const deleteError = $derived(
		remove.error instanceof Error
			? remove.error.message
			: remove.error
				? String(remove.error)
				: null
	);
	const deleteBlocked = $derived(isTemplateWorkspaceConflict(remove.error));

	function openDeleteDialog() {
		deleteName = '';
		forcedDelete = false;
		deleteOpen = true;
	}

	async function confirmDelete() {
		if (!deleteConfirmed) return;
		try {
			await remove.mutateAsync({ force: forcedDelete });
			deleteOpen = false;
			await queryClient.invalidateQueries({ queryKey: templateKeys.all });
			await goto(resolve('/(app)/templates'));
		} catch {
			// Surfaced inline through `deleteError` (and the force prompt on 409).
		}
	}
</script>

<h2 class="text-content text-base font-semibold">General</h2>
<p class="text-content-muted mt-1 text-sm">Template identity and defaults.</p>
{#if template.data && template.isError}
	<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
		Refresh failed: {template.error?.message ?? 'Could not refresh the template.'}
	</p>
{/if}
{#if template.data}
	<form class="mt-5" onsubmit={submit}>
		<Card class="p-5">
			<dl class="space-y-4 text-sm">
				<label class="grid gap-1.5">
					<span class="text-content-muted">Name</span>
					<Input
						bind:value={form.name}
						autocomplete="off"
						autocapitalize="none"
						spellcheck="false"
					/>
					{#if renaming && !form.allow_renames}
						<span class="text-xs text-[var(--ld-warning)]">
							This template does not allow renames. Check “Allow renames” below to rename it;
							existing workspace links to the old name will stop resolving.
						</span>
					{:else}
						<span class="text-content-faint text-xs">
							Lowercase letters, digits, “-” and “_”; 2-64 characters.
						</span>
					{/if}
				</label>
				<label class="grid gap-1.5">
					<span class="text-content-muted">Display name</span>
					<Input bind:value={form.display_name} placeholder="Not provided" />
				</label>
				<label class="grid gap-1.5">
					<span class="text-content-muted">Description</span>
					<textarea
						bind:value={form.description}
						rows="3"
						class="border-line bg-surface text-content w-full resize-y rounded-md border px-3 py-2 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
						placeholder="Not provided"></textarea>
				</label>
				<label class="grid gap-1.5">
					<span class="text-content-muted">Icon</span>
					<Input bind:value={form.icon} placeholder="/icon.svg or a URL" />
				</label>
				<label class="grid gap-1.5">
					<span class="text-content-muted">Deprecation message</span>
					<Input
						bind:value={form.deprecation_message}
						placeholder="Empty means the template is not deprecated"
					/>
					<span class="text-content-faint text-xs">
						A non-empty message marks the template deprecated everywhere; clearing it reactivates
						the template.
					</span>
				</label>
				<label class="flex items-center gap-2">
					<input
						type="checkbox"
						bind:checked={form.allow_renames}
						class="border-line size-4 rounded"
					/>
					<span>Allow renames</span>
				</label>
				<label class="flex items-center gap-2">
					<input
						type="checkbox"
						bind:checked={form.browser_only}
						class="border-line size-4 rounded"
					/>
					<span>Browser-only connections</span>
				</label>
				<span class="text-content-faint -mt-1 text-xs">
					When checked, workspaces built from this template refuse non-browser connections —
					the raw SSH tunnel, TCP port forwarding, terminal tickets minted with a
					non-session token, and the desktop SSH transports. The dashboard in a browser
					keeps working. Saved values apply to existing workspaces at their next
					connection attempt. A deployment configured browser-only refuses these paths for
					every template regardless of this setting.
				</span>
				<label class="grid gap-1.5">
					<span class="text-content-muted">Maximum port sharing level</span>
					<select
						class="border-line bg-surface text-content h-9 w-full rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
						name="max_port_share_level"
						bind:value={form.max_port_share_level}
					>
						<option value="owner">Owner — port sharing disabled</option>
						<option value="organization">Organization — same organization only</option>
						<option value="authenticated">Authenticated — any signed-in user</option>
						<option value="public">Public — anyone with the URL</option>
					</select>
					<span class="text-content-faint text-xs">
						{portShareCapExplanation(form.max_port_share_level)}
					</span>
				</label>
			</dl>
		</Card>
		{#if formError}
			<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{formError}</p>
		{/if}
		{#if saveError}
			<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
				Save failed: {saveError}
			</p>
		{/if}
		{#if successMessage}
			<p class="mt-3 text-sm text-[var(--ld-success)]" role="status">
				{successMessage}
			</p>
		{/if}
		<div class="mt-4 flex items-center justify-end gap-2">
			<Button
				type="button"
				variant="outline"
				disabled={!dirty || save.isPending}
				onclick={() => {
					if (template.data) form = templateSettingsForm(template.data);
					formError = null;
					successMessage = null;
				}}
			>
				Reset
			</Button>
			<Button type="submit" loading={save.isPending} disabled={!canSave}>Save changes</Button>
		</div>
	</form>

	<h2 class="text-content mt-8 text-base font-semibold">Lifecycle policies</h2>
	<p class="text-content-muted mt-1 text-sm">
		Live template-wide automation values: the scheduler and activity pings read them on every
		evaluation, so saving applies to existing workspaces — no per-workspace copy exists.
	</p>
	<Card class="mt-3 p-5">
		{#if schedule.data}
			<dl class="space-y-2 text-sm">
				{#each policyStatusRows as row (row.field)}
					<div class="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
						<dt class="text-content-muted">{row.label}</dt>
						<dd
							class={row.disabled || row.unknown
								? 'text-content-faint text-xs'
								: 'text-content'}
						>
							{row.value}
						</dd>
					</div>
				{/each}
				<div class="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
					<dt class="text-content-muted">Running-job cancellation</dt>
					<dd class="text-content-faint text-xs">
						{cancelJobsLabel(schedule.data.allow_user_cancel_jobs)}
					</dd>
				</div>
			</dl>
		{:else if schedule.isPending}
			<p class="text-content-muted text-sm" role="status">Loading current values…</p>
		{:else if schedule.isError}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">
				Current values unavailable:
				{schedule.error?.message ?? 'Could not load the template schedule contract.'}
				The editor below still shows the values from the template row.
			</p>
		{:else}
			<p class="text-content-faint text-sm">
				No current values reported — this deployment predates the lifecycle-policy columns.
			</p>
		{/if}
	</Card>
	<form class="mt-3" onsubmit={submitPolicies}>
		<Card class="p-5">
			<dl class="space-y-4 text-sm">
				{#each POLICY_MS_FIELDS as field (field)}
					<label class="grid gap-1.5">
						<span class="text-content-muted">{POLICY_FIELD_META[field].label}</span>
						<Input
							bind:value={policyForm[field]}
							inputmode="numeric"
							autocomplete="off"
							placeholder="Milliseconds, or empty to leave unchanged"
						/>
						<span class="text-content-faint text-xs">
							{#if policyForm[field].trim() === '0'}
								{POLICY_FIELD_META[field].disabledLabel}
							{:else}
								{POLICY_FIELD_META[field].help}
							{/if}
						</span>
					</label>
				{/each}
				<label class="flex items-center gap-2">
					<input
						type="checkbox"
						bind:checked={policyForm.allow_user_cancel_jobs}
						class="border-line size-4 rounded"
					/>
					<span>Workspace users may cancel running jobs</span>
				</label>
				<span class="text-content-faint text-xs">
					When unchecked, ONLY the deployment owner role overrides the running-job restriction,
					and only after the normal authorization ceiling. Workspace ownership alone does not
					override it; pending-job cancellation remains exempt.
				</span>
			</dl>
		</Card>
		{#if policyError}
			<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{policyError}</p>
		{/if}
		{#if policySaveError}
			<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
				Save failed: {policySaveError}
			</p>
		{/if}
		{#if policySuccess}
			<p class="mt-3 text-sm text-[var(--ld-success)]" role="status">{policySuccess}</p>
		{/if}
		<div class="mt-4 flex items-center justify-end gap-2">
			<Button
				type="button"
				variant="outline"
				disabled={!policiesDirty || savePolicies.isPending}
				onclick={() => {
					if (template.data) policyForm = templatePoliciesForm(template.data);
					policyError = null;
					policySuccess = null;
				}}
			>
				Reset
			</Button>
			<Button type="submit" loading={savePolicies.isPending} disabled={!canSavePolicies}>
				Save policies
			</Button>
		</div>
	</form>

	<h2 class="text-content mt-8 text-base font-semibold">Details</h2>
	<Card class="mt-3 p-5">
		<dl class="space-y-3 text-sm">
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Active version id</dt>
				<dd class="font-code max-w-64 truncate text-xs">
					{template.data.active_version_id || 'None'}
				</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Provisioner</dt>
				<dd>{template.data.provisioner}</dd>
			</div>
			<div class="flex justify-between gap-4">
				<dt class="text-content-muted">Updated</dt>
				<dd>{template.data.updated_at}</dd>
			</div>
		</dl>
	</Card>

	<h2 class="text-content mt-8 text-base font-semibold">Danger zone</h2>
	<Card class="mt-3 flex flex-wrap items-center justify-between gap-3 p-5">
		<div class="text-sm">
			<p>Delete this template</p>
			<p class="text-content-muted mt-1">
				Existing workspaces must be deleted first (or delete anyway with force); their pinned
				versions keep working until the workspaces go away.
			</p>
		</div>
		<Button variant="destructive" size="sm" onclick={openDeleteDialog}>Delete template</Button>
	</Card>

	<Dialog bind:open={deleteOpen} title={`Delete ${template.data.name}?`}>
		<p>
			Deletion removes the template
			<strong class="text-content">{template.data.display_name || template.data.name}</strong>
			so no new versions can be published. This cannot be undone from here.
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
					Type the template name <code>{template.data.name}</code> to confirm
				</span>
				<Input
					bind:value={deleteName}
					autocomplete="off"
					autocapitalize="none"
					spellcheck="false"
					placeholder={template.data.name}
					disabled={remove.isPending}
				/>
			</label>
			{#if deleteError}
				<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
					Delete failed: {deleteError}
				</p>
			{/if}
			{#if deleteBlocked}
				<label class="mt-3 flex items-center gap-2 text-sm">
					<input type="checkbox" bind:checked={forcedDelete} class="border-line size-4 rounded" />
					<span>Delete anyway, leaving the listed workspaces and their builds intact</span>
				</label>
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
					disabled={!deleteConfirmed || (deleteBlocked && !forcedDelete)}
				>
					{deleteBlocked && forcedDelete ? 'Force delete template' : 'Delete template'}
				</Button>
			</div>
		</form>
	</Dialog>
{:else if identity.resolving}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading template settings…</p>
{:else if identity.missing}
	<EmptyState
		title="No organization selected"
		description="This template address needs an organization to resolve. Pick one in the organization switcher, or open the template from the templates list."
	/>
{:else if template.isPending}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading template settings…</p>
{:else if template.isError}
	<EmptyState
		title="Settings unavailable"
		description={template.error?.message ?? 'Could not load this template.'}
	/>
{:else}
	<EmptyState
		title="Template not found"
		description="No template with this name exists in the selected organization."
	/>
{/if}
