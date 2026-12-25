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
	} from '$lib/api/queries/templates';
	import {
		availableWorkspaceOwnersQueryOptions,
		createWorkspaceForUserMutationOptions,
		createWorkspaceMutationOptions,
		workspaceKeys,
	} from '$lib/api/queries/workspaces';
	import { WORKSPACE_NAME_PATTERN } from '$lib/api/workspaces';
	import type { CreateWorkspaceRequest, User } from '$lib/api/types.gen';
	import {
		createEvaluationTransport,
		createParameterEvaluator,
		pruneHiddenValues,
		type EvaluationResult,
		type ParameterEvaluator,
	} from '$lib/parameter-evaluation';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import WorkspaceCreationExternalAuth from '$lib/components/workspace-creation-external-auth.svelte';
	import WorkspaceCreationParameters from '$lib/components/workspace-creation-parameters.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { useTemplateIdentity } from '$lib/template-identity.svelte';
	import {
		canPickTemplateVersion,
		isCredentialParameterName,
		ownerForSubmit,
		ownerPickerEntries,
		workspaceExternalAuthContext,
		workspaceVersionForSubmit,
	} from '$lib/workspace-creation';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];
	type DestinationMode = 'manual' | 'auto';
	type DestinationDiagnostic = {
		field: string;
		message: string;
		blocking: boolean;
	};

	// Gate 93 emits `mode` and `param.<name>` on the existing destination.
	// Keep parsing here rather than trusting the authoring route: portable
	// links can be edited or copied from an untrusted source.
	function parseDestinationSearch(searchParams: URLSearchParams): {
		mode: DestinationMode;
		name: string;
		values: Record<string, string>;
		diagnostics: DestinationDiagnostic[];
	} {
		const diagnostics: DestinationDiagnostic[] = [];
		const modeValues = searchParams.getAll('mode');
		let mode: DestinationMode = 'manual';
		if (modeValues.length > 1) {
			diagnostics.push({
				field: 'mode',
				message: 'The creation mode was ambiguous; manual mode was selected.',
				blocking: true,
			});
		} else if (modeValues.length === 1) {
			const requested = modeValues[0];
			if (requested === 'manual' || requested === 'auto') mode = requested;
			else {
				diagnostics.push({
					field: 'mode',
					message: 'The creation mode was not recognized; manual mode was selected.',
					blocking: true,
				});
			}
		}

		// `name` is optional for automatic destinations. Manual routes retain
		// their existing blank-name behavior; automatic routes can also accept
		// an explicit name without changing the gate-93 URL contract.
		const nameValues = mode === 'auto' ? searchParams.getAll('name') : [];
		let name = '';
		if (nameValues.length > 1) {
			diagnostics.push({
				field: 'name',
				message: 'The workspace name was ambiguous; automatic creation is paused.',
				blocking: true,
			});
		} else if (nameValues.length === 1) {
			name = nameValues[0].trim();
		}

		const values = Object.create(null) as Record<string, string>;
		const processed = new Set<string>();
		for (const key of searchParams.keys()) {
			if (!key.startsWith('param.') || processed.has(key)) continue;
			processed.add(key);
			const parameterName = key.slice('param.'.length);
			if (!parameterName) {
				diagnostics.push({
					field: 'parameters',
					message: 'A parameter name was missing; the value was ignored.',
					blocking: true,
				});
				continue;
			}
			const supplied = searchParams.getAll(key);
			if (supplied.length !== 1) {
				diagnostics.push({
					field: parameterName,
					message: 'The parameter was supplied more than once; its value was ignored.',
					blocking: true,
				});
				continue;
			}
			if (isCredentialParameterName(parameterName)) {
				diagnostics.push({
					field: parameterName,
					message: 'Credential-like parameters are not accepted in destination URLs.',
					blocking: false,
				});
				continue;
			}
			// Do not trim or stringify: an explicit empty value is meaningful.
			values[parameterName] = supplied[0];
		}
		return { mode, name, values, diagnostics };
	}

	function filterDestinationParameters(
		descriptors: readonly Pick<ParameterDescriptor, 'name' | 'sensitive' | 'ephemeral'>[],
		values: Readonly<Record<string, string>>
	): { values: Record<string, string>; diagnostics: DestinationDiagnostic[] } {
		const byName = new Map(descriptors.map((descriptor) => [descriptor.name, descriptor]));
		const safe = Object.create(null) as Record<string, string>;
		const diagnostics: DestinationDiagnostic[] = [];
		for (const [name, value] of Object.entries(values)) {
			const descriptor = byName.get(name);
			if (!descriptor) {
				diagnostics.push({
					field: name,
					message: 'The parameter is not declared by this version; its value was ignored.',
					blocking: false,
				});
				continue;
			}
			if (descriptor.sensitive || descriptor.ephemeral || isCredentialParameterName(name)) {
				diagnostics.push({
					field: name,
					message: 'Sensitive, ephemeral, or credential-like values are not read from URLs.',
					blocking: false,
				});
				continue;
			}
			safe[name] = value;
		}
		return { values: safe, diagnostics };
	}

	function makeAutomaticWorkspaceName(): string {
		const uuid = globalThis.crypto?.randomUUID?.();
		const suffix = uuid
			? uuid.replace(/-/g, '').slice(0, 12)
			: Math.random().toString(36).slice(2, 14) || 'workspace';
		return `workspace-${suffix}`.slice(0, 64);
	}

	// Strict organization-scoped resolution: `createWorkspace` below is
	// issued against the resolved row's id, so a workspace is never created
	// from a same-named template in another organization.
	const identity = useTemplateIdentity($page.data.me as User | null | undefined);
	const name = $derived(identity.name);
	const templateBackHref = $derived(
		identity.withIdentity(resolve('/(app)/templates/[name]', { name })) as `/${string}`
	);
	const template = reactiveQuery(() => identity.byName());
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
	let destinationDiagnostics = $state<DestinationDiagnostic[]>([]);
	let destinationIdentityInitialized = $state('');
	let destinationParametersInitialized = $state('');
	let embedVersionChanged = $state(false);
	let autoCancelled = $state(false);
	let automaticCreationStarted = $state(false);
	let evaluationError = $state('');
	let externalAuthReadyKey = $state('');
	let externalAuthResolvedKey = $state('');
	const targetOwner = $derived(ownerForSubmit(ownerUsername, me.data?.username));
	const delegating = $derived(Boolean(targetOwner));
	const requestedDestination = $derived(parseDestinationSearch($page.url.searchParams));
	const hasDestinationQuery = $derived(
		$page.url.searchParams.has('mode') ||
			[...$page.url.searchParams.keys()].some((key) => key.startsWith('param.'))
	);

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
	const externalAuthContextKey = $derived(
		workspaceExternalAuthContext(buildVersionId, targetOwner ?? '', delegating)
	);
	const externalAuthResolved = $derived(
		Boolean(externalAuthContextKey) && externalAuthResolvedKey === externalAuthContextKey
	);
	const externalAuthReady = $derived(
		Boolean(externalAuthContextKey) && externalAuthReadyKey === externalAuthContextKey
	);
	// Only manual delegated submission may proceed without a target-owner
	// status read. Automatic confirmation always requires resolved self status.
	const externalAuthCreationReady = $derived(
		delegating || (externalAuthResolved && externalAuthReady)
	);

	const presets = reactiveQuery(() =>
		templateVersionPresetsQueryOptions(template.data?.id, buildVersionId)
	);
	const presetItems = $derived(presets.data ?? []);
	const selectedPreset = $derived(
		presetItems.find((preset) => preset.id === selectedPresetId) ?? null
	);
	// The automatic confirmation does not render the preset picker. Preserve
	// the ordinary form's default-preset behavior without overriding Custom.
	$effect(() => {
		if (requestedDestination.mode !== 'auto' || autoCancelled || selectedPresetId) return;
		const fallback = presetItems.find((preset) => preset.is_default);
		if (fallback) selectedPresetId = fallback.id;
	});
	const parameters = reactiveQuery(() =>
		templateVersionParametersQueryOptions(template.data?.id, submittedVersionId)
	);
	const baseDescriptors = $derived((parameters.data ?? []).map(describeParameter));
	const destinationIdentityKey = $derived(
		template.data
			? JSON.stringify([identity.organizationId, template.data.id, $page.url.search])
			: ''
	);
	const destinationParametersKey = $derived(
		destinationIdentityKey && submittedVersionId && parameters.isSuccess
			? JSON.stringify([destinationIdentityKey, submittedVersionId])
			: ''
	);
	const destinationErrors = $derived(
		Object.fromEntries(
			destinationDiagnostics
				.filter((diagnostic) => diagnostic.blocking)
				.map((diagnostic) => [diagnostic.field, diagnostic.message] as const)
		)
	);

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
	const parameterWarnings = $derived(evaluated?.warnings ?? []);
	const parameterErrors = $derived({
		...(evaluated && Object.keys(evaluated.errors).length > 0
			? evaluated.errors
			: validationErrors),
		...destinationErrors,
	});
	const evaluationPending = $derived(
		evaluating ||
			(parameters.isSuccess &&
				!evaluated &&
				!evaluationError &&
				Object.keys(validationErrors).length === 0)
	);
	const destinationEvaluationBlocked = $derived(
		hasDestinationQuery && (evaluationPending || Boolean(evaluationError))
	);
	const automaticIdentityMatches = $derived(
		Boolean(
			template.data &&
				identity.organizationId &&
				(template.data.organization_id === identity.organizationId ||
					identity.organization?.id === template.data.organization_id ||
					identity.organization?.name === identity.organizationId)
		)
	);
	const autoPanelVisible = $derived(
		requestedDestination.mode === 'auto' &&
			!autoCancelled &&
			destinationIdentityInitialized === destinationIdentityKey &&
			Boolean(template.data && submittedVersionId)
	);
	const automaticParameterSummary = $derived(
		Object.entries(parameterValues).flatMap(([parameterName, value]) => {
			const descriptor = descriptors.find((candidate) => candidate.name === parameterName);
			if (
				!descriptor ||
				descriptor.sensitive ||
				descriptor.ephemeral ||
				isCredentialParameterName(parameterName)
			) {
				return [];
			}
			return [{ name: parameterName, value }];
		})
	);
	const automaticReady = $derived(
		requestedDestination.mode === 'auto' &&
			!autoCancelled &&
			!automaticCreationStarted &&
			destinationIdentityInitialized === destinationIdentityKey &&
			destinationParametersInitialized === destinationParametersKey &&
			automaticIdentityMatches &&
			Boolean(template.data && submittedVersionId) &&
			parameters.isSuccess &&
			externalAuthResolved &&
			externalAuthReady &&
			!evaluationPending &&
			!evaluationError &&
			destinationDiagnostics.length === 0 &&
			Object.keys(parameterErrors).length === 0 &&
			!validateName(workspaceName) &&
			!creation.isPending &&
			!creationForUser.isPending
	);

	$effect(() => {
		const templateId = template.data?.id ?? '';
		const version = submittedVersionId;
		evaluated = null;
		validationErrors = {};
		evaluationError = '';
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
				evaluationError = '';
				const pruned = pruneHiddenValues(parameterValues, result.descriptors);
				if (Object.keys(pruned).length !== Object.keys(parameterValues).length) {
					parameterValues = pruned;
				}
			},
			onValidation: (fields) => {
				validationErrors = fields;
				evaluationError = '';
			},
			onFailure: () => {
				// Do not reflect transport or server text into a portable
				// destination's error state; it may contain supplied values.
				evaluationError =
					'Parameter validation could not be completed. Review the parameters and try again.';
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

	// Reset all destination-owned state when the organization, resolved row,
	// or source query changes. In particular, never carry parameter values
	// from a same-named template in another organization.
	$effect(() => {
		const key = destinationIdentityKey;
		if (!key || key === destinationIdentityInitialized) return;
		const parsed = parseDestinationSearch($page.url.searchParams);
		destinationIdentityInitialized = key;
		destinationParametersInitialized = '';
		embedVersionChanged = false;
		destinationDiagnostics = parsed.diagnostics;
		parameterValues = {};
		selectedPresetId = '';
		autoCancelled = false;
		automaticCreationStarted = false;
		externalAuthReadyKey = '';
		externalAuthResolvedKey = '';
		submissionError = null;
		evaluationError = '';
		if (parsed.mode === 'auto') {
			workspaceName = parsed.name || makeAutomaticWorkspaceName();
			nameError = workspaceName ? validateName(workspaceName) : null;
		} else {
			workspaceName = '';
			nameError = null;
		}
	});

	// Wait for the resolved version's schemas before applying URL values.
	// The first evaluator pass may therefore use defaults; this pass then
	// submits the safe overrides and obtains conditional descriptors.
	$effect(() => {
		const key = destinationParametersKey;
		if (!key || key === destinationParametersInitialized || embedVersionChanged) return;
		const parsed = parseDestinationSearch($page.url.searchParams);
		const filtered = filterDestinationParameters(baseDescriptors, parsed.values);
		destinationParametersInitialized = key;
		destinationDiagnostics = [...parsed.diagnostics, ...filtered.diagnostics];
		parameterValues = filtered.values;
	});

	function reviewDestination(): void {
		// Explicitly abandon automatic mode and clear blocking URL diagnostics
		// so the recipient can review and edit the ordinary creation form.
		autoCancelled = true;
		automaticCreationStarted = false;
		destinationDiagnostics = [];
	}

	async function createWorkspace(): Promise<boolean> {
		const tpl = template.data;
		const automaticRequest = !autoCancelled && requestedDestination.mode === 'auto';
		nameError = validateName(workspaceName);
		if (
			nameError ||
			!tpl ||
			creation.isPending ||
			creationForUser.isPending ||
			(automaticRequest && !automaticIdentityMatches) ||
			(automaticRequest
				? !externalAuthResolved || !externalAuthReady
				: !externalAuthCreationReady) ||
			destinationEvaluationBlocked ||
			Object.keys(parameterErrors).length > 0
		) {
			return false;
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
			return true;
		} catch (error) {
			if (error instanceof ApiError) {
				const field = error.validations?.[0];
				submissionError = field ? `${field.field}: ${field.detail}` : error.message;
			} else {
				submissionError = error instanceof Error ? error.message : 'Could not create the workspace';
			}
			return false;
		}
	}

	async function submit(event: FormSubmitEvent): Promise<void> {
		event.preventDefault();
		await createWorkspace();
	}

	async function confirmAutomaticCreate(): Promise<void> {
		// This is the only automatic mutation entry point. It is called by the
		// confirmation button, never by an effect or by parameter evaluation.
		if (!automaticReady || automaticCreationStarted) return;
		automaticCreationStarted = true;
		const created = await createWorkspace();
		if (!created) {
			// A failed automatic attempt falls back to the reviewable form;
			// it must not retry from a reactive evaluation or organization change.
			automaticCreationStarted = false;
			autoCancelled = true;
		}
	}
</script>

{#if identity.resolving}
	<p class="text-content-muted text-sm" role="status">Loading template…</p>
{:else if identity.missing}
	<EmptyState
		title="No organization selected"
		description="This template address needs an organization to resolve. Pick one in the organization switcher, or open the template from the templates list."
	>
		<a class="text-action text-sm hover:underline" href={resolve('/(app)/templates')}>
			Browse templates
		</a>
	</EmptyState>
{:else}
	<QueryState
		pending={template.isPending}
		error={template.error}
		hasData={Boolean(template.data)}
		notFound={!template.data && !template.isPending && !template.isError}
		loadingText="Loading template…"
		errorTitle="Template unavailable"
		notFoundTitle="Template not found"
		notFoundDescription="No template with this name exists in the selected organization. Check the organization switcher or pick the template from the templates list."
		actionHref="/templates"
		actionLabel="Back to templates"
	>
		{#if template.data}
			{@const tpl = template.data}
			<div class="mb-6">
				<p class="text-content-muted text-sm">
					<a
						class="text-action hover:underline"
						href={identity.withIdentity(resolve('/(app)/templates/[name]', { name }))}
					>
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
				actionHref={templateBackHref}
				actionLabel="Back to template"
			>
				<Card class="max-w-2xl p-5">
					{#if destinationDiagnostics.length > 0}
						<div
							class="mb-5 rounded-md border border-[var(--ld-danger)] p-3 text-sm text-[var(--ld-danger)]"
							role="alert"
							data-testid="workspace-destination-diagnostics"
						>
							<p class="font-medium">Destination parameters need review</p>
							<ul class="mt-2 flex flex-col gap-1">
								{#each destinationDiagnostics as diagnostic, index (index)}
									<li>
										<span class="font-code">{diagnostic.field || 'parameters'}</span>: {diagnostic.message}
									</li>
								{/each}
							</ul>
						</div>
					{/if}
					{#if evaluationError}
						<p class="mb-5 text-sm text-[var(--ld-danger)]" role="alert">{evaluationError}</p>
					{/if}
					{#if parameterWarnings.length > 0}
						<div
							class="mb-5 rounded-md border border-line p-3 text-sm"
							role="status"
							aria-live="polite"
							data-testid="workspace-parameter-diagnostics"
						>
							<p class="text-content font-medium">Parameter diagnostics</p>
							<ul class="text-content-muted mt-2 flex flex-col gap-1">
								{#each parameterWarnings as warning, index (index)}
									<li>
										<span class="font-code">{warning.field || 'parameters'}</span>: {warning.message}
									</li>
								{/each}
							</ul>
						</div>
					{/if}
					{#if autoPanelVisible && Object.keys(parameterErrors).length > 0}
						<div
							class="mb-5 rounded-md border border-[var(--ld-danger)] p-3 text-sm text-[var(--ld-danger)]"
							role="alert"
							data-testid="workspace-evaluation-errors"
						>
							<p class="font-medium">Parameter validation errors</p>
							<ul class="mt-2 flex flex-col gap-1">
								{#each Object.entries(parameterErrors) as [field, message] (field)}
									<li><span class="font-code">{field || 'parameters'}</span>: {message}</li>
								{/each}
							</ul>
						</div>
					{/if}
					{#if autoPanelVisible}
						<div class="flex flex-col gap-4" data-testid="automatic-create-confirmation">
							<div>
								<h2 class="text-content text-base font-semibold">Confirm automatic workspace creation</h2>
								<p class="text-content-muted mt-1 text-sm">
									The link requested automatic creation. No workspace has been created yet.
								</p>
							</div>
							{#if !automaticIdentityMatches || !parameters.isSuccess || evaluationPending}
								<p class="text-content-muted text-sm" role="status">Loading or validating parameters…</p>
							{/if}
							{#key externalAuthContextKey}
								<WorkspaceCreationExternalAuth
									versionId={buildVersionId}
									ownerUsername={targetOwner ?? ''}
									{delegating}
									bind:readyKey={externalAuthReadyKey}
									bind:resolvedKey={externalAuthResolvedKey}
								/>
							{/key}
							{#if nameError}
								<p class="text-sm text-[var(--ld-danger)]" role="alert">{nameError}</p>
							{/if}
							<p class="text-content-muted text-sm">
								Workspace name:
								<code class="font-code text-content">
									{nameError ? 'Review required' : workspaceName || 'Preparing…'}
								</code>
							</p>
							{#if automaticParameterSummary.length > 0}
								<div class="rounded-md border border-line p-3 text-sm">
									<p class="text-content font-medium">Parameters from the link</p>
									<ul class="text-content-muted mt-2 flex flex-col gap-1">
										{#each automaticParameterSummary as parameter (parameter.name)}
											<li><code>{parameter.name}={parameter.value || '(empty)'}</code></li>
										{/each}
									</ul>
								</div>
							{/if}
							{#if submissionError}
								<p class="text-sm text-[var(--ld-danger)]" role="alert">{submissionError}</p>
							{/if}
							<div class="flex flex-wrap justify-end gap-2">
								<Button
									variant="outline"
									onclick={reviewDestination}
									disabled={creation.isPending || creationForUser.isPending}
								>
									Review and edit instead
								</Button>
								<Button
									onclick={confirmAutomaticCreate}
									loading={creation.isPending || creationForUser.isPending}
									disabled={!automaticReady}
								>
									Confirm and create
								</Button>
							</div>
						</div>
					{:else}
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
										embedVersionChanged = true;
										autoCancelled = true;
										automaticCreationStarted = false;
										destinationDiagnostics = parseDestinationSearch(
											$page.url.searchParams
										).diagnostics;
										evaluationError = '';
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
							evaluating={evaluationPending}
						/>

						{#key externalAuthContextKey}
							<WorkspaceCreationExternalAuth
								versionId={buildVersionId}
								ownerUsername={targetOwner ?? ''}
								{delegating}
								bind:readyKey={externalAuthReadyKey}
								bind:resolvedKey={externalAuthResolvedKey}
							/>
						{/key}

						{#if submissionError}
							<p class="text-sm text-[var(--ld-danger)]" role="alert">{submissionError}</p>
						{/if}

						{#if destinationDiagnostics.length > 0}
							<div>
								<Button variant="outline" onclick={reviewDestination}>
									Review and edit manually
								</Button>
							</div>
						{/if}

						<div class="flex justify-end gap-2">
							<Button
								variant="outline"
								onclick={() =>
								// eslint-disable-next-line svelte/no-navigation-without-resolve -- resolved path with identity query appended
									void goto(identity.withIdentity(resolve('/(app)/templates/[name]', { name })))}
							>
								Cancel
							</Button>
							<Button
								type="submit"
								loading={creation.isPending || creationForUser.isPending}
								disabled={!workspaceName.trim() ||
									!externalAuthCreationReady ||
									destinationEvaluationBlocked ||
									Object.keys(parameterErrors).length > 0}
							>
								Create workspace
							</Button>
						</div>
						</form>
					{/if}
				</Card>
			</QueryState>
		{/if}
	</QueryState>
{/if}
