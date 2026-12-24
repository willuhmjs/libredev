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
		templateByNameQueryOptions,
		templateVersionParametersQueryOptions,
		templateVersionPresetsQueryOptions,
		templateVersionsQueryOptions,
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
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import WorkspaceCreationParameters from '$lib/components/workspace-creation-parameters.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import {
		canPickTemplateVersion,
		ownerForSubmit,
		ownerPickerEntries,
		workspaceVersionForSubmit,
	} from '$lib/workspace-creation';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const name = $derived($page.params.name ?? '');
	const template = reactiveQuery(() => templateByNameQueryOptions(name));
	const versions = reactiveQuery(() => templateVersionsQueryOptions(template.data?.id));
	const versionItems = $derived(versions.data ?? []);
	const templateAccess = reactiveQuery(() =>
		authorizationCheckQueryOptions(
			{
				action: 'update',
				resource: 'template',
				resourceId: template.data?.id ?? '',
			},
			Boolean(template.data)
		)
	);
	const canManageTemplate = $derived(canPickTemplateVersion(templateAccess.data?.allowed));
	const activeVersion = $derived(
		versionItems.find((version) => version.id === template.data?.active_version_id) ?? null
	);
	const queryClient = useQueryClient();
	const creation = createMutation(() => createWorkspaceMutationOptions());
	const creationForUser = createMutation(() => createWorkspaceForUserMutationOptions());
	// Delegated-create support: the owner picker only appears for callers
	// with user-read inside this template's organization; a 403/404 keeps
	// the form a plain self-service create.
	const me = reactiveQuery(meQueryOptions);
	const owners = reactiveQuery(() => availableWorkspaceOwnersQueryOptions(template.data?.id));
	const ownerItems = $derived(ownerPickerEntries(owners.data?.owners ?? [], me.data?.username));

	let versionId = $state('');
	let workspaceName = $state('');
	let ownerUsername = $state('');
	let submissionError = $state<string | null>(null);
	let nameError = $state<string | null>(null);
	let selectedPresetId = $state('');
	let parameterValues = $state<Record<string, string>>({});

	// Non-managers stay on the active version. Managers may default to the
	// newest succeeded import when no active version is available.
	$effect(() => {
		const active = template.data?.active_version_id ?? '';
		if (!canManageTemplate) {
			versionId = active;
		} else if (!versionItems.some((version) => version.id === versionId)) {
			versionId = active || versionItems.find((v) => v.job_status === 'succeeded')?.id || '';
		}
	});

	const submittedVersionId = $derived(
		workspaceVersionForSubmit(versionId, template.data?.active_version_id, canManageTemplate)
	);
	// Presets belong to the version that gets built: the server only accepts
	// a `preset_id` naming a preset of the built version. Enumerate the
	// resolved build version's own presets — the active version for unpinned
	// creates, the pinned version for pins — so every selectable succeeded
	// version (older pins included) offers its own preset picker.
	const buildVersionId = $derived(submittedVersionId || (template.data?.active_version_id ?? ''));

	const presets = reactiveQuery(() =>
		templateVersionPresetsQueryOptions(template.data?.id, buildVersionId)
	);
	const presetItems = $derived(presets.data ?? []);
	const selectedPreset = $derived(
		presetItems.find((preset) => preset.id === selectedPresetId) ?? null
	);
	const parameters = reactiveQuery(() =>
		templateVersionParametersQueryOptions(template.data?.id, submittedVersionId)
	);
	const baseDescriptors = $derived((parameters.data ?? []).map(describeParameter));

	// Dynamic evaluation (see the /workspaces/new page for the full shape):
	// conditional defaults, visibility, and owner-dependent values are
	// recomputed server-side as inputs change; evaluated descriptors replace
	// the stored ones so the form matches what the enqueue will enforce.
	let evaluated = $state<EvaluationResult | null>(null);
	let evaluating = $state(false);
	let validationErrors = $state<Record<string, string>>({});
	let evaluatorRef: ParameterEvaluator | undefined;
	let evaluatorEpoch = $state(0);
	const descriptors = $derived(evaluated?.descriptors ?? baseDescriptors);
	const parameterErrors = $derived(
		evaluated && Object.keys(evaluated.errors).length > 0 ? evaluated.errors : validationErrors
	);

	$effect(() => {
		const templateId = template.data?.id ?? '';
		const version = submittedVersionId;
		evaluated = null;
		validationErrors = {};
		evaluating = false;
		evaluatorRef = undefined;
		evaluatorEpoch += 1;
		if (!templateId || !version) return;
		const instance = createParameterEvaluator({
			transport: createEvaluationTransport(templateId, version),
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
		const tpl = template.data;
		nameError = validateName(workspaceName);
		if (nameError || !tpl || creation.isPending || creationForUser.isPending) {
			return;
		}

		submissionError = null;
		const pinnedVersionId = workspaceVersionForSubmit(
			versionId,
			tpl.active_version_id,
			canManageTemplate
		);
		// The picker lists exactly the presets of the built version, so the
		// selection is valid for this create whatever version it pins.
		const usePreset = selectedPreset;
		const input: CreateWorkspaceRequest = {
			name: workspaceName.trim(),
			template_id: tpl.id,
			...(pinnedVersionId ? { template_version_id: pinnedVersionId } : {}),
			...(usePreset ? { preset_id: usePreset.id } : {}),
			parameters: creationParameterOverrides(descriptors, usePreset, parameterValues),
		};
		// Owner never travels in the body: self-service posts
		// `/workspaces`, delegation posts `/users/{user}/workspaces` with
		// the identical document; the server proves both sides.
		const targetOwner = ownerForSubmit(ownerUsername, me.data?.username);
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
</script>

<QueryState
	pending={template.isPending}
	error={template.error}
	hasData={Boolean(template.data)}
	notFound={!template.data && !template.isPending && !template.isError}
	loadingText="Loading template…"
	errorTitle="Template unavailable"
	notFoundTitle="Template not found"
	actionHref="/templates"
	actionLabel="Back to templates"
>
	{#if template.data}
		{@const tpl = template.data}
		<div class="mb-6">
			<p class="text-content-muted text-sm">
				<a class="text-action hover:underline" href={resolve('/(app)/templates/[name]', { name })}>
					{tpl.display_name || tpl.name}
				</a>
			</p>
			<h1 class="text-content mt-1 text-lg font-semibold">Create workspace</h1>
			<p class="text-content-muted text-sm">
				Name the workspace; the first start build enqueues automatically.
			</p>
		</div>

		<QueryState
			pending={versions.isPending}
			error={versions.error}
			hasData={Boolean(versions.data)}
			empty={versionItems.length === 0}
			loadingText="Loading versions…"
			errorTitle="Versions unavailable"
			emptyTitle="No versions published yet"
			emptyDescription="Publish or activate a version before creating a workspace."
			actionHref={`/templates/${encodeURIComponent(name)}`}
			actionLabel="Back to template"
		>
			<Card class="max-w-2xl p-5">
				<form class="flex flex-col gap-5" onsubmit={submit} novalidate>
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
										{version.name}{version.id === tpl.active_version_id ? ' (active)' : ''} - import {version.job_status}{version.archived
											? ' - archived'
											: ''}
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
								{activeVersion?.name ?? tpl.active_version_id ?? 'No active version'}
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
						resetKey={`${tpl.id}:${buildVersionId}`}
						parametersLoaded={parameters.isSuccess}
						errors={parameterErrors}
						{evaluating}
					/>

					{#if submissionError}
						<p class="text-sm text-[var(--ld-danger)]" role="alert">{submissionError}</p>
					{/if}

					<div class="flex justify-end gap-2">
						<Button
							variant="outline"
							onclick={() => void goto(resolve('/(app)/templates/[name]', { name }))}
						>
							Cancel
						</Button>
						<Button
							type="submit"
							loading={creation.isPending || creationForUser.isPending}
							disabled={!workspaceName.trim() || Object.keys(parameterErrors).length > 0}
						>
							Create workspace
						</Button>
					</div>
				</form>
			</Card>
		</QueryState>
	{/if}
</QueryState>
