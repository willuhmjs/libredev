<script lang="ts">
	import { page } from '$app/stores';
	import { untrack } from 'svelte';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import { describeParameter } from '$lib/api/parameters';
	import { templateVersionParametersQueryOptions } from '$lib/api/queries/templates';
	import {
		buildParametersQueryOptions,
		workspaceBuildMutationOptions,
		workspaceBuildsQueryOptions,
		workspaceByNameQueryOptions,
		workspaceKeys,
	} from '$lib/api/queries/workspaces';
	import type { User } from '$lib/api/types.gen';
	import {
		createEvaluationTransport,
		createParameterEvaluator,
		evaluationFromValidations,
		pruneHiddenValues,
		type EvaluationResult,
		type ParameterEvaluator,
	} from '$lib/parameter-evaluation';
	import Button from '$lib/components/ui/button.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import WorkspaceCreationParameters from '$lib/components/workspace-creation-parameters.svelte';
	import { resolveOwner } from '$lib/guard';
	import { reactiveQuery } from '$lib/query.svelte';
	import { parseWorkspaceSegment } from '$lib/urls';
	import {
		buildParameterErrors,
		buildParameterOverrides,
		buildStartRequest,
		canStartWorkspace,
		REDACTED_BUILD_PARAMETER,
		readableBuildParameterValues,
		evaluationPreviousParameters,
		latestWorkspaceBuild,
	} from '$lib/workspace-parameters';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const me: User | null | undefined = $derived($page.data.me);
	const owner = $derived(resolveOwner($page.params.owner, me));
	const workspaceName = $derived(parseWorkspaceSegment($page.params.workspace ?? '').name);
	const workspace = reactiveQuery(() => workspaceByNameQueryOptions(owner, workspaceName));
	const builds = reactiveQuery(() => workspaceBuildsQueryOptions(workspace.data?.id));
	const latestBuild = $derived(latestWorkspaceBuild(builds.data));
	const buildParameters = reactiveQuery(() => buildParametersQueryOptions(latestBuild?.id));
	const versionParameters = reactiveQuery(() =>
		templateVersionParametersQueryOptions(
			workspace.data?.template_id,
			latestBuild?.template_version_id
		)
	);

	const queryClient = useQueryClient();
	const enqueue = createMutation(() => workspaceBuildMutationOptions(workspace.data?.id));

	let parameterValues = $state<Record<string, string>>({});
	let baselineValues = $state<Record<string, string>>({});
	let evaluated = $state<EvaluationResult | null>(null);
	let evaluating = $state(false);
	let validationErrors = $state<Record<string, string>>({});
	let evaluationFailure = $state<string | null>(null);
	let submissionError = $state<string | null>(null);
	let successMessage = $state<string | null>(null);
	let evaluatorRef: ParameterEvaluator | undefined;
	let evaluatorEpoch = $state(0);
	let initializedBuildId = $state<string | null>(null);
	let initializedFor = $state<string | null>(null);

	const currentParameters = $derived(buildParameters.data ?? []);
	const baseDescriptors = $derived((versionParameters.data ?? []).map(describeParameter));
	const descriptors = $derived(evaluated?.descriptors ?? baseDescriptors);
	const serverParameterErrors = $derived({
		...(evaluated?.errors ?? {}),
		...validationErrors,
	});
	const parameterErrors = $derived(
		buildParameterErrors(descriptors, currentParameters, parameterValues, serverParameterErrors)
	);
	const hasRedactedSensitiveValues = $derived(
		currentParameters.some(
			(parameter) =>
				parameter.value === REDACTED_BUILD_PARAMETER &&
				descriptors.some((descriptor) => descriptor.name === parameter.name && descriptor.sensitive)
		)
	);
	const canSubmit = $derived(
		Boolean(
			workspace.data &&
			latestBuild &&
			initializedFor === latestBuild.id &&
			canStartWorkspace(workspace.data.status) &&
			!evaluating &&
			!evaluationFailure &&
			!enqueue.isPending &&
			Object.keys(parameterErrors).length === 0
		)
	);
	const startLabel = $derived(
		workspace.data?.status === 'stopped' ? 'Start workspace' : 'Restart workspace'
	);

	function errorMessage(error: unknown, fallback: string): string {
		if (error instanceof ApiError) {
			const validations = error.validations
				?.map((validation) => `${validation.field}: ${validation.detail}`)
				.join('; ');
			return validations || error.message;
		}
		return error instanceof Error ? error.message : fallback;
	}

	// Initialize once per selected build. Background refreshes must not erase
	// dirty input while the user is repairing a validation mismatch.
	$effect(() => {
		const buildId = latestBuild?.id ?? null;
		if (initializedBuildId !== buildId) {
			initializedBuildId = buildId;
			initializedFor = null;
			parameterValues = {};
			baselineValues = {};
			evaluated = null;
			validationErrors = {};
			evaluationFailure = null;
			submissionError = null;
			successMessage = null;
		}
		if (!buildId || initializedFor === buildId) return;
		const parameters = buildParameters.data;
		const schemas = versionParameters.data;
		if (parameters === undefined || schemas === undefined) return;
		const initialDescriptors = schemas.map(describeParameter);
		baselineValues = readableBuildParameterValues(parameters, initialDescriptors);
		parameterValues = { ...baselineValues };
		initializedFor = buildId;
	});

	// Use the same debounced WebSocket/one-shot evaluator as workspace
	// creation. `previous` carries only readable durable values; redacted
	// secrets remain server-side and are never put in the form or requests.
	$effect(() => {
		const buildId = latestBuild?.id;
		const templateId = workspace.data?.template_id;
		const versionId = latestBuild?.template_version_id;
		evaluated = null;
		validationErrors = {};
		evaluationFailure = null;
		evaluating = false;
		evaluatorRef = undefined;
		evaluatorEpoch += 1;
		if (!buildId || !templateId || !versionId || initializedFor !== buildId) return;

		const previous = evaluationPreviousParameters(buildParameters.data ?? [], baseDescriptors);
		const instance = createParameterEvaluator({
			transport: createEvaluationTransport(templateId, versionId, undefined, previous),
			onPendingChange: (pending) => {
				evaluating = pending;
			},
			onResult: (result) => {
				evaluated = result;
				validationErrors = {};
				evaluationFailure = null;
				evaluating = false;
				const pruned = pruneHiddenValues(parameterValues, result.descriptors);
				if (Object.keys(pruned).length !== Object.keys(parameterValues).length) {
					parameterValues = pruned;
				}
			},
			onValidation: (fields) => {
				validationErrors = fields;
				evaluationFailure = null;
				evaluating = false;
			},
			onFailure: (error) => {
				evaluationFailure = errorMessage(error, 'Could not evaluate the parameters.');
				evaluating = false;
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

	// Re-evaluate after every edit, including the initial evaluation. The
	// descriptor read is untracked so an evaluation landing cannot retrigger
	// itself; pruning hidden values is the only intentional follow-up edit.
	$effect(() => {
		void evaluatorEpoch;
		const instance = evaluatorRef;
		const values = parameterValues;
		if (!instance) return;
		evaluating = true;
		validationErrors = {};
		evaluationFailure = null;
		untrack(() => {
			const current = evaluated?.descriptors ?? baseDescriptors;
			instance.submit(buildParameterOverrides(current, buildParameters.data ?? [], values));
		});
	});

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		const ws = workspace.data;
		const build = latestBuild;
		if (!ws || !build || !canSubmit || enqueue.isPending) return;
		const overrides = buildParameterOverrides(descriptors, currentParameters, parameterValues);
		submissionError = null;
		successMessage = null;
		try {
			const created = await enqueue.mutateAsync(buildStartRequest(build, overrides));
			await queryClient.invalidateQueries({ queryKey: workspaceKeys.all });
			successMessage = `Build #${created.build_number} queued.`;
		} catch (error) {
			if (error instanceof ApiError && error.validations?.length) {
				validationErrors = evaluationFromValidations(error.validations);
			}
			submissionError = errorMessage(error, 'Could not start the workspace build.');
		}
	}
</script>

<h2 class="text-content text-base font-semibold">Parameters</h2>
<p class="text-content-muted mt-1 text-sm">Effective build parameters for {workspaceName}.</p>

{#if workspace.isPending && !workspace.data}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading workspace…</p>
{:else if !workspace.data}
	<div class="mt-5">
		<EmptyState
			title="Workspace unavailable"
			description={workspace.error?.message ?? 'No workspace matched this address.'}
		/>
	</div>
{:else}
	{@const ws = workspace.data}
	{#if workspace.isError}
		<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {workspace.error?.message ?? 'Could not refresh the workspace.'}
		</p>
	{/if}

	{#if builds.isPending && !builds.data}
		<p class="text-content-muted mt-5 text-sm" role="status">Loading workspace builds…</p>
	{:else if !builds.data}
		<div class="mt-5">
			<EmptyState
				title="Parameters unavailable"
				description={builds.error?.message ?? 'Could not load this workspace’s builds.'}
			/>
		</div>
	{:else if !latestBuild}
		<div class="mt-5">
			<EmptyState
				title="No builds yet"
				description="Start this workspace once before editing its effective build parameters."
			/>
		</div>
	{:else}
		{@const build = latestBuild}
		{#if (buildParameters.isPending && buildParameters.data === undefined) || (versionParameters.isPending && versionParameters.data === undefined)}
			<p class="text-content-muted mt-5 text-sm" role="status">Loading build parameters…</p>
		{:else if (buildParameters.isError && buildParameters.data === undefined) || (versionParameters.isError && versionParameters.data === undefined)}
			<div class="mt-5">
				<EmptyState
					title="Parameters unavailable"
					description={buildParameters.error?.message ??
						versionParameters.error?.message ??
						'Could not load the build parameters.'}
				/>
			</div>
		{:else if buildParameters.data !== undefined && versionParameters.data !== undefined}
			<p class="text-content-muted mt-5 text-sm">
				Build #{build.build_number} · {build.template_version_name}
			</p>
			{#if builds.isError || buildParameters.isError || versionParameters.isError}
				<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
					Refresh failed: {builds.error?.message ??
						buildParameters.error?.message ??
						versionParameters.error?.message}
				</p>
			{/if}
			{#if !canStartWorkspace(ws.status)}
				<p class="text-content-muted mt-3 text-sm" role="status">
					Stop the workspace and wait for its active build to finish before starting a new one.
				</p>
			{/if}
			{#if hasRedactedSensitiveValues}
				<p class="text-content-muted mt-3 text-sm">
					Sensitive values remain redacted. Unchanged secrets are inherited; enter a new value to
					replace one.
				</p>
			{/if}
			{#if evaluationFailure}
				<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
					Parameter evaluation failed: {evaluationFailure}
				</p>
			{/if}

			<form
				class="mt-5 flex max-w-2xl flex-col gap-5"
				onsubmit={submit}
				novalidate
				aria-busy={evaluating || enqueue.isPending}
			>
				<WorkspaceCreationParameters
					{descriptors}
					bind:values={parameterValues}
					{baselineValues}
					baselineLabel="Current"
					showBaselineValues
					parametersLoaded={buildParameters.isSuccess && versionParameters.isSuccess}
					errors={parameterErrors}
					{evaluating}
					disabled={!canStartWorkspace(ws.status) || enqueue.isPending}
					emptyMessage="This build’s template version declares no editable parameters."
				/>

				{#if evaluated && evaluated.warnings.length > 0}
					<ul
						class="text-content-muted flex flex-col gap-1 text-xs"
						aria-label="Parameter warnings"
					>
						{#each evaluated.warnings as warning (`${warning.field}:${warning.code}`)}
							<li>{warning.field}: {warning.message}</li>
						{/each}
					</ul>
				{/if}
				{#if submissionError}
					<p class="text-sm text-[var(--ld-danger)]" role="alert">{submissionError}</p>
				{/if}
				{#if successMessage}
					<p class="text-content-muted text-sm" role="status">{successMessage}</p>
				{/if}
				<div class="flex justify-end">
					<Button type="submit" loading={enqueue.isPending} disabled={!canSubmit}>
						{startLabel}
					</Button>
				</div>
			</form>
		{:else}
			<p class="text-content-muted mt-5 text-sm" role="status">Loading build parameters…</p>
		{/if}
	{/if}
{/if}
