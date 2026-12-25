<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { untrack } from 'svelte';
	import {
		creationParameterOverrides,
		describeParameter,
	} from '$lib/api/parameters';
	import { templateVersionParametersQueryOptions } from '$lib/api/queries/templates';
	import type { User } from '$lib/api/types.gen';
	import EmptyState from '$lib/components/empty-state.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import {
		createEvaluationTransport,
		createParameterEvaluator,
		pruneHiddenValues,
		type EvaluationResult,
		type ParameterEvaluator,
	} from '$lib/parameter-evaluation';
	import { reactiveQuery } from '$lib/query.svelte';
	import { useTemplateIdentity } from '$lib/template-identity.svelte';
	import EmbedView from './embed-view.svelte';

	// Resolve the name inside the selected organization before issuing any
	// parameter request. The query key includes organization and id pin, so an
	// organization switch cannot reuse another organization's template row.
	const identity = useTemplateIdentity($page.data.me as User | null | undefined);
	const template = reactiveQuery(() => identity.byName());
	const activeVersionId = $derived(template.data?.active_version_id ?? '');
	const parameters = reactiveQuery(() =>
		templateVersionParametersQueryOptions(template.data?.id, activeVersionId || undefined)
	);
	const baseDescriptors = $derived((parameters.data ?? []).map(describeParameter));
	const origin = $derived($page.url.origin);
	const workspacePath = $derived(
		template.data
			? resolve('/(app)/templates/[name]/new-workspace', { name: template.data.name })
			: ''
	);

	let evaluated = $state<EvaluationResult | null>(null);
	let evaluating = $state(false);
	let validationErrors = $state<Record<string, string>>({});
	let evaluationError = $state('');
	let parameterValues = $state<Record<string, string>>({});
	let evaluatorRef: ParameterEvaluator | undefined;
	let evaluatorEpoch = $state(0);
	const descriptors = $derived(evaluated?.descriptors ?? baseDescriptors);
	const parameterErrors = $derived(
		Object.keys(validationErrors).length > 0 ? validationErrors : (evaluated?.errors ?? {})
	);
	const warnings = $derived(evaluated?.warnings ?? []);
	const evaluationPending = $derived(
		evaluating ||
			(parameters.isSuccess &&
				!evaluated &&
				!evaluationError &&
				Object.keys(validationErrors).length === 0)
	);

	// Re-create the evaluator when the resolved row or version changes. This
	// also clears values on an organization switch, preventing stale values
	// from one organization's same-named template entering the next one's URL.
	$effect(() => {
		const organizationId = identity.organizationId;
		const templateId = template.data?.id ?? '';
		const version = activeVersionId;
		evaluated = null;
		evaluating = false;
		validationErrors = {};
		evaluationError = '';
		parameterValues = {};
		evaluatorRef = undefined;
		evaluatorEpoch += 1;
		if (!organizationId || !templateId || !version) return;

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
			onFailure: (error) => {
				evaluationError =
					error instanceof Error ? error.message : 'Could not validate the parameters.';
			},
		});
		evaluatorRef = instance;
		return () => {
			if (evaluatorRef === instance) evaluatorRef = undefined;
			evaluatorEpoch += 1;
			instance.dispose();
		};
	});

	// Submit only overrides; defaults and conditional visibility stay under
	// the server evaluator's control. The descriptor read is untracked so an
	// evaluation response does not cause an evaluation loop.
	$effect(() => {
		void evaluatorEpoch;
		const instance = evaluatorRef;
		const values = parameterValues;
		if (!instance) return;
		untrack(() => {
			instance.submit(creationParameterOverrides(descriptors, null, values));
		});
	});
</script>

{#if identity.resolving}
	<p class="text-content-muted text-sm" role="status">Loading embed settings…</p>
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
		loadingText="Loading embed settings…"
		errorTitle="Template unavailable"
		notFoundTitle="Template not found"
		notFoundDescription="No template with this name exists in the selected organization."
		actionHref="/templates"
		actionLabel="Back to templates"
	>
		{#if template.data}
			{@const tpl = template.data}
			{#if !tpl.active_version_id}
				<EmptyState
					title="No active version"
					description="Publish and activate a template version before configuring an open button."
				/>
			{:else}
				<QueryState
					pending={parameters.isPending}
					error={parameters.error}
					hasData={Boolean(parameters.data)}
					loadingText="Loading template parameters…"
					errorTitle="Parameters unavailable"
					errorDescription="The parameter schemas could not be loaded. Try again before configuring the button."
					onRetry={() => void parameters.refetch()}
				>
					<EmbedView
						template={tpl}
						{origin}
						{workspacePath}
						{descriptors}
						bind:values={parameterValues}
						errors={parameterErrors}
						{warnings}
						evaluating={evaluationPending}
						parametersLoaded={parameters.isSuccess}
						{evaluationError}
					/>
				</QueryState>
			{/if}
		{/if}
	</QueryState>
{/if}
