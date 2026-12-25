<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { untrack } from 'svelte';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import {
		creationParameterOverrides,
		describeParameter,
		type ParameterDescriptor,
	} from '$lib/api/parameters';
	import { authorizationCheckQueryOptions, meQueryOptions } from '$lib/api/queries/auth';
	import {
		templateVersionParametersQueryOptions,
		templateVersionPresetsQueryOptions,
		templateVersionsQueryOptions,
		templatesQueryOptions,
	} from '$lib/api/queries/templates';
	import {
		availableWorkspaceOwnersQueryOptions,
		createWorkspaceForUserMutationOptions,
		createWorkspaceMutationOptions,
		workspaceKeys,
	} from '$lib/api/queries/workspaces';
	import { WORKSPACE_NAME_PATTERN } from '$lib/api/workspaces';
	import type { CreateWorkspaceRequest } from '$lib/api/types.gen';
	import {
		createEvaluationTransport,
		createParameterEvaluator,
		pruneHiddenValues,
		type EvaluationResult,
		type ParameterEvaluator,
	} from '$lib/parameter-evaluation';
	import Button from '$lib/components/ui/button.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import WorkspaceCreationExternalAuth from '$lib/components/workspace-creation-external-auth.svelte';
	import WorkspaceCreationParameters from '$lib/components/workspace-creation-parameters.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { CONTROL_PLANE_DESCRIPTION, CONTROL_PLANE_TITLE } from '$lib/status';
	import { initialTemplateSelection } from '$lib/template-starters';
	import {
		canPickTemplateVersion,
		ownerForSubmit,
		ownerPickerEntries,
		workspaceExternalAuthContext,
		workspaceVersionForSubmit,
	} from '$lib/workspace-creation';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const templates = reactiveQuery(templatesQueryOptions);
	const templateItems = $derived(templates.data?.items ?? []);

	const queryClient = useQueryClient();
	const creation = createMutation(() => createWorkspaceMutationOptions());
	const creationForUser = createMutation(() => createWorkspaceForUserMutationOptions());
	// Delegated-create support: see the owner picker below; the query only
	// answers for callers with user-read inside the template's org, and a
	// failure simply keeps the form a plain self-service create.
	const me = reactiveQuery(meQueryOptions);

	let templateId = $state('');
	let versionId = $state('');
	let workspaceName = $state('');
	let ownerUsername = $state('');
	let submissionError = $state<string | null>(null);
	let nameError = $state<string | null>(null);
	let selectedPresetId = $state('');
	let parameterValues = $state<Record<string, string>>({});
	let externalAuthReadyKey = $state('');
	let externalAuthResolvedKey = $state('');

	// `?template=<id>` (set when continuing here from the starter publish
	// flow) preselects the template once the list confirms the id is usable;
	// a stale or foreign id leaves the picker on its empty default.
	const templateParam = $derived($page.url.searchParams.get('template') ?? '');
	let preselectApplied = $state(false);

	$effect(() => {
		if (preselectApplied || templates.isPending || !templates.data) return;
		preselectApplied = true;
		templateId = initialTemplateSelection(templateParam, templates.data.items);
	});

	const selectedTemplate = $derived(templateItems.find((tpl) => tpl.id === templateId) ?? null);
	const owners = reactiveQuery(() => availableWorkspaceOwnersQueryOptions(selectedTemplate?.id));
	const ownerItems = $derived(ownerPickerEntries(owners.data?.owners ?? [], me.data?.username));
	const targetOwner = $derived(ownerForSubmit(ownerUsername, me.data?.username));
	const delegating = $derived(Boolean(targetOwner));
	const versions = reactiveQuery(() => templateVersionsQueryOptions(selectedTemplate?.id));
	const versionItems = $derived(versions.data ?? []);
	const templateAccess = reactiveQuery(() =>
		authorizationCheckQueryOptions(
			{
				action: 'update',
				resource: 'template',
				resourceId: selectedTemplate?.id ?? '',
			},
			Boolean(selectedTemplate)
		)
	);
	const canManageTemplate = $derived(canPickTemplateVersion(templateAccess.data?.allowed));
	const activeVersion = $derived(
		versionItems.find((version) => version.id === selectedTemplate?.active_version_id) ?? null
	);

	// Keep the picked version valid when the template changes. Non-managers
	// always stay on the active version; managers may choose another succeeded import.
	$effect(() => {
		const active = selectedTemplate?.active_version_id ?? '';
		if (!canManageTemplate) {
			versionId = active;
		} else if (!versionItems.some((version) => version.id === versionId)) {
			versionId = active || versionItems.find((v) => v.job_status === 'succeeded')?.id || '';
		}
	});

	const submittedVersionId = $derived(
		workspaceVersionForSubmit(versionId, selectedTemplate?.active_version_id, canManageTemplate)
	);
	// Presets belong to the version that gets built: the server only accepts
	// a `preset_id` naming a preset of the built version. Enumerate the
	// resolved build version's own presets — the active version for unpinned
	// creates, the pinned version for pins — so every selectable succeeded
	// version (older pins included) offers its own preset picker.
	const buildVersionId = $derived(
		submittedVersionId || (selectedTemplate?.active_version_id ?? '')
	);
	const externalAuthContextKey = $derived(
		workspaceExternalAuthContext(buildVersionId, targetOwner ?? '', delegating)
	);
	const externalAuthResolved = $derived(
		Boolean(externalAuthContextKey) && externalAuthResolvedKey === externalAuthContextKey
	);
	const externalAuthReady = $derived(
		Boolean(externalAuthContextKey) && externalAuthReadyKey === externalAuthContextKey
	);
	// A delegated manual create cannot query the target owner's links. Keep
	// that explicit submission server-checked and show the boundary in the
	// panel; self-service creation always fails closed until status resolves.
	const externalAuthCreationReady = $derived(
		delegating || (externalAuthResolved && externalAuthReady)
	);

	const presets = reactiveQuery(() =>
		templateVersionPresetsQueryOptions(selectedTemplate?.id, buildVersionId)
	);
	const presetItems = $derived(presets.data ?? []);
	const selectedPreset = $derived(
		presetItems.find((preset) => preset.id === selectedPresetId) ?? null
	);
	const parameters = reactiveQuery(() =>
		templateVersionParametersQueryOptions(selectedTemplate?.id, submittedVersionId)
	);
	const baseDescriptors = $derived((parameters.data ?? []).map(describeParameter));

	// Dynamic evaluation: conditional defaults/visibility and owner-dependent
	// values are recomputed on the server whenever an input changes (debounced
	// WebSocket with a one-shot fallback). Evaluated descriptors replace the
	// stored ones so prompts appear, disappear, and gain defaults/choices as
	// the version's conditions dictate.
	let evaluated = $state<EvaluationResult | null>(null);
	let evaluating = $state(false);
	let validationErrors = $state<Record<string, string>>({});
	let evaluatorRef: ParameterEvaluator | undefined;
	let evaluatorEpoch = $state(0);
	const descriptors = $derived(evaluated?.descriptors ?? baseDescriptors);
	const parameterErrors = $derived(
		evaluated && Object.keys(evaluated.errors).length > 0 ? evaluated.errors : validationErrors
	);
	const canSubmit = $derived(
		Boolean(
			templateId &&
			workspaceName.trim() &&
			!nameError &&
			externalAuthCreationReady &&
			!creation.isPending &&
			!creationForUser.isPending
		) && Object.keys(parameterErrors).length === 0
	);

	$effect(() => {
		const template = templateId;
		const version = submittedVersionId;
		evaluated = null;
		validationErrors = {};
		evaluating = false;
		evaluatorRef = undefined;
		evaluatorEpoch += 1;
		if (!template || !version) return;
		const instance = createParameterEvaluator({
			transport: createEvaluationTransport(template, version),
			onPendingChange: (pending) => {
				evaluating = pending;
			},
			onResult: (result) => {
				evaluated = result;
				validationErrors = {};
				const pruned = pruneHiddenValues(parameterValues, result.descriptors);
				if (Object.keys(pruned).length !== Object.keys(parameterValues).length) {
					parameterValues = pruned;
				}
			},
			onValidation: (fields) => {
				validationErrors = fields;
			},
		});
		evaluatorRef = instance;
		evaluatorEpoch += 1;
		return () => {
			if (evaluatorRef === instance) {
				evaluatorRef = undefined;
				evaluatorEpoch += 1;
			}
			instance.dispose();
		};
	});

	// Re-evaluate on every input/preset change. The descriptor read is
	// untracked: an evaluation landing must not re-trigger evaluation (the
	// prune above is what settles the loop).
	$effect(() => {
		void evaluatorEpoch;
		const instance = evaluatorRef;
		const values = parameterValues;
		const preset = selectedPreset;
		if (!instance) return;
		untrack(() => {
			const current: ParameterDescriptor[] = evaluated?.descriptors ?? baseDescriptors;
			instance.submit(creationParameterOverrides(current, preset, values));
		});
	});

	function validateName(value: string): string | null {
		const trimmed = value.trim();
		if (!trimmed) return 'Pick a name for the workspace.';
		if (!WORKSPACE_NAME_PATTERN.test(trimmed)) {
			return 'Start with a lowercase letter; lowercase letters, digits, and dashes only (max 64).';
		}
		return null;
	}

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		nameError = validateName(workspaceName);
		if (nameError || !selectedTemplate || creation.isPending || creationForUser.isPending) {
			return;
		}
		submissionError = null;
		if (!externalAuthCreationReady) {
			submissionError = 'Resolve the Git provider requirements below before creating this workspace.';
			return;
		}
		const pinnedVersionId = workspaceVersionForSubmit(
			versionId,
			selectedTemplate.active_version_id,
			canManageTemplate
		);
		// The picker lists exactly the presets of the built version, so the
		// selection is valid for this create whatever version it pins.
		const usePreset = selectedPreset;
		const input: CreateWorkspaceRequest = {
			name: workspaceName.trim(),
			template_id: selectedTemplate.id,
			...(pinnedVersionId ? { template_version_id: pinnedVersionId } : {}),
			...(usePreset ? { preset_id: usePreset.id } : {}),
			parameters: creationParameterOverrides(descriptors, usePreset, parameterValues),
		};
		// The owner never travels in the body: self-service posts
		// `/workspaces`, a delegated create posts `/users/{user}/workspaces`
		// with the identical document. The server re-checks both sides.
		try {
			const workspace = targetOwner
				? await creationForUser.mutateAsync({ user: targetOwner, input })
				: await creation.mutateAsync(input);
			await queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
			await goto(
				resolve('/(app)/@[owner]/[workspace]', {
					owner: workspace.owner.username,
					workspace: workspace.name,
				})
			);
		} catch (error) {
			if (error instanceof ApiError) {
				const field = error.validations?.[0];
				submissionError = field ? `${field.field}: ${field.detail}` : error.message;
			} else {
				submissionError = error instanceof Error ? error.message : 'Could not create the workspace';
			}
		}
	}

	// 404 on the templates list means the templates router is not mounted yet;
	// 503 means it is mounted without a database. Both read as control-plane
	// not available rather than "no templates".
	const listUnavailable = $derived(
		templates.error instanceof ApiError &&
			(templates.error.status === 404 ||
				templates.error.status === 503 ||
				templates.error.status === 0)
	);
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">Create workspace</h1>
	<p class="text-content-muted text-sm">
		Pick a template, name the workspace, and the first start build enqueues automatically.
	</p>
</div>

<QueryState
	pending={templates.isPending}
	error={templates.error}
	hasData={Boolean(templates.data)}
	empty={templateItems.length === 0}
	loadingText="Loading templates…"
	errorTitle={listUnavailable ? CONTROL_PLANE_TITLE : 'Templates unavailable'}
	errorDescription={listUnavailable ? CONTROL_PLANE_DESCRIPTION : undefined}
	notFoundTitle={CONTROL_PLANE_TITLE}
	notFoundDescription={CONTROL_PLANE_DESCRIPTION}
	emptyTitle="No templates published yet"
	emptyDescription="Publish a template from the templates page, optionally starting from its starter catalog, then return here."
	actionHref="/templates"
	actionLabel="Browse templates"
>
	<form class="flex max-w-2xl flex-col gap-5" onsubmit={submit} novalidate>
		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Template</span>
			<select
				class="border-line bg-surface text-content h-9 w-full rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
				name="template"
				bind:value={templateId}
				onchange={() => {
					versionId = '';
					selectedPresetId = '';
					parameterValues = {};
					ownerUsername = '';
				}}
			>
				<option value="">Choose a template…</option>
				{#each templateItems as tpl (tpl.id)}
					<option value={tpl.id}>{tpl.display_name || tpl.name}</option>
				{/each}
			</select>
		</label>

		{#if selectedTemplate}
			{#if canManageTemplate}
				<label class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Version</span>
					<select
						class="border-line bg-surface text-content h-9 w-full rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
						name="version"
						bind:value={versionId}
						onchange={() => {
							parameterValues = {};
							selectedPresetId = '';
						}}
					>
						<option value="">Template default (active version)</option>
						{#each versionItems as version (version.id)}
							<option value={version.id} disabled={version.job_status !== 'succeeded'}>
								{version.name}{version.id === selectedTemplate.active_version_id ? ' (active)' : ''} -
								import
								{version.job_status}{version.archived ? ' - archived' : ''}
							</option>
						{/each}
					</select>
					<span class="text-content-faint text-xs">
						Versions whose import job has not succeeded cannot start a build; the server rejects
						them with a conflict.
					</span>
				</label>
			{:else}
				<div class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Version</span>
					<p class="text-content text-sm" data-testid="active-template-version">
						{activeVersion?.name ?? selectedTemplate.active_version_id ?? 'No active version'}
					</p>
					<span class="text-content-faint text-xs">
						Only the current active version is available for your account.
					</span>
				</div>
			{/if}

			<WorkspaceCreationParameters
				presets={presetItems}
				{descriptors}
				showPresets={Boolean(buildVersionId)}
				bind:presetId={selectedPresetId}
				bind:values={parameterValues}
				resetKey={`${templateId}:${buildVersionId}`}
				parametersLoaded={parameters.isSuccess}
				errors={parameterErrors}
				{evaluating}
			/>
		{/if}

		<label class="flex flex-col gap-1.5 text-sm">
			<span class="text-content-muted">Workspace name</span>
			<Input
				name="name"
				bind:value={workspaceName}
				required
				autocomplete="off"
				placeholder="my-workspace"
				oninput={() => {
					nameError = workspaceName ? validateName(workspaceName) : null;
				}}
			/>
			{#if nameError}
				<span class="text-xs text-[var(--ld-danger)]" role="alert">{nameError}</span>
			{:else}
				<span class="text-content-faint text-xs">
					Lowercase letters, digits, and dashes; unique per owner.
				</span>
			{/if}
		</label>

		{#if ownerItems.length > 0}
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Owner</span>
				<select
					class="border-line bg-surface text-content h-9 w-full rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
					name="owner"
					bind:value={ownerUsername}
					data-testid="workspace-owner"
				>
					<option value="">
						Yourself{me.data?.username ? ` (@${me.data.username})` : ''}
					</option>
					{#each ownerItems as owner (owner.username)}
						<option value={owner.username}>{owner.name} (@{owner.username})</option>
					{/each}
				</select>
				<span class="text-content-faint text-xs">
					The workspace, its quota, and its notifications belong to the owner; the first build
					records you as the creator.
				</span>
			</label>
		{:else if owners.isError}
			<p class="text-content-faint text-xs" data-testid="workspace-owner-unavailable">
				Owner selection is not available for this template; the workspace will belong to you.
			</p>
		{/if}

		{#if selectedTemplate}
			{#key externalAuthContextKey}
				<WorkspaceCreationExternalAuth
					versionId={buildVersionId}
					ownerUsername={targetOwner ?? ''}
					{delegating}
					bind:readyKey={externalAuthReadyKey}
					bind:resolvedKey={externalAuthResolvedKey}
				/>
			{/key}
		{/if}

		{#if submissionError}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">{submissionError}</p>
		{/if}

		<div class="flex justify-end gap-2">
			<Button variant="outline" onclick={() => void goto(resolve('/(app)/workspaces'))}>
				Cancel
			</Button>
			<Button
				type="submit"
				loading={creation.isPending || creationForUser.isPending}
				disabled={!canSubmit}
			>
				{delegating ? 'Create for selected owner' : 'Create workspace'}
			</Button>
		</div>
	</form>
</QueryState>
