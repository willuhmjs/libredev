<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { queryOptions } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import {
		composeTemplate,
		decodeComposeArchive,
		listBuilderBases,
		listBuilderModules,
		type BuilderBase,
		type BuilderModule,
		type BuilderVariable,
		type ComposeResponse,
	} from '$lib/api/template-builder';
	import {
		activateTemplateVersion,
		createTemplate,
		createTemplateVersion,
		getTemplateVersion,
		uploadTemplateArchive,
	} from '$lib/api/templates';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { withTemplateIdentity } from '$lib/template-identity';
	import {
		addModule,
		buildComposeRequest,
		compatibleModulesFor,
		initialValues,
		label,
		removeModule,
		validateVariables,
		variablesForSelection,
		WIZARD_STEPS,
		type VariableValue,
		type VariableValues,
		type WizardStep,
	} from '$lib/template-builder';

	const NAME_PATTERN = /^[a-z0-9]$|^[a-z0-9][a-z0-9_-]{0,62}[a-z0-9]$/;

	const bases = reactiveQuery(() =>
		queryOptions({
			queryKey: ['templates', 'builder', 'bases'],
			queryFn: listBuilderBases,
			staleTime: 600_000,
			retry: 0,
		})
	);

	// The catalog routes 404 (spec-17 existence hiding) while the deployment
	// disables the builder, and the deployment config that carries the flag is
	// RBAC-gated — so the 404 is the wizard's feature-detection signal.
	const disabled = $derived(bases.error instanceof ApiError && bases.error.status === 404);
	const baseList = $derived(bases.data?.bases ?? []);

	let baseId = $state('');
	let selectedIds = $state<string[]>([]);
	let values = $state<VariableValues>({});
	let step = $state<WizardStep>('base');
	let composed = $state<ComposeResponse | null>(null);
	let serverErrors = $state<Record<string, string>>({});
	let variablesError = $state('');
	let activeFile = $state('main.tf');
	let name = $state('');
	let displayName = $state('');
	let description = $state('');
	let stage = $state<'idle' | 'composing' | 'publishing'>('idle');
	let status = $state('');
	let failure = $state<string | null>(null);

	const selectedBase = $derived(baseList.find((entry) => entry.id === baseId) ?? null);

	const catalog = reactiveQuery(() =>
		queryOptions({
			queryKey: ['templates', 'builder', 'modules', baseId],
			queryFn: () => listBuilderModules(baseId),
			enabled: baseId !== '',
			staleTime: 600_000,
			retry: 0,
		})
	);
	const offerableModules = $derived(compatibleModulesFor(selectedBase, catalog.data?.modules));
	const selectedModules = $derived(
		(catalog.data?.modules ?? []).filter((module) => selectedIds.includes(module.id))
	);
	const variables = $derived(variablesForSelection(selectedBase, selectedModules));
	/** Base first, then the selection in catalog order — the form's sections. */
	const variableSources = $derived<ReadonlyArray<BuilderBase | BuilderModule>>([
		...(selectedBase ? [selectedBase] : []),
		...selectedModules,
	]);
	const localErrors = $derived(validateVariables(variables, values));
	const canCompose = $derived(
		Boolean(selectedBase) && stage === 'idle' && Object.keys(localErrors).length === 0
	);
	const canPublish = $derived(
		composed !== null && NAME_PATTERN.test(name.trim()) && stage === 'idle'
	);
	const stepIndex = $derived(WIZARD_STEPS.indexOf(step));
	const activeComposeFile = $derived(
		composed?.files.find((file) => file.path === activeFile) ?? null
	);

	function describeError(error: unknown): string {
		if (error instanceof ApiError) {
			const field = error.validations?.[0];
			return field ? `${field.field}: ${field.detail}` : (error.detail ?? error.message);
		}
		return error instanceof Error ? error.message : 'The request failed';
	}

	function pickBase(id: string): void {
		baseId = id;
		// The module catalog and every edit are base-scoped: reset downstream.
		selectedIds = [];
		values = {};
		composed = null;
		serverErrors = {};
		variablesError = '';
		step = 'modules';
	}

	function toggleModule(module: BuilderModule, checked: boolean): void {
		selectedIds = checked
			? addModule(offerableModules, selectedIds, module.id)
			: removeModule(offerableModules, selectedIds, module.id);
		composed = null;
	}

	function isRequired(variable: BuilderVariable): boolean {
		return variable.required;
	}

	function setValue(variable: BuilderVariable, raw: VariableValue): void {
		values = {
			...values,
			[variable.source]: { ...(values[variable.source] ?? {}), [variable.name]: raw },
		};
		composed = null;
	}

	function seedVariables(): void {
		// Keep edits made for sources that survive the selection change, and
		// seed newly exposed variables from their catalog defaults.
		const seeded = initialValues(variables);
		const next: VariableValues = {};
		for (const variable of variables) {
			const existing = values[variable.source]?.[variable.name];
			const source = (next[variable.source] ??= {});
			source[variable.name] =
				existing !== undefined ? existing : (seeded[variable.source]?.[variable.name] ?? '');
		}
		values = next;
	}

	async function compose(): Promise<boolean> {
		if (!selectedBase) return false;
		seedVariables();
		const errors = validateVariables(variables, values);
		localErrorsSnapshot = errors;
		if (Object.keys(errors).length > 0) {
			variablesError = 'Fix the highlighted variables before previewing.';
			return false;
		}
		variablesError = '';
		if (stage !== 'publishing') stage = 'composing';
		failure = null;
		try {
			composed = await composeTemplate(buildComposeRequest(selectedBase, selectedModules, values));
			serverErrors = {};
			activeFile = composed.files.some((file) => file.path === 'main.tf')
				? 'main.tf'
				: (composed.files[0]?.path ?? '');
			return true;
		} catch (error) {
			composed = null;
			if (error instanceof ApiError && error.validations?.length) {
				serverErrors = Object.fromEntries(
					error.validations.map((entry) => [entry.field, entry.detail])
				);
			} else {
				failure = describeError(error);
			}
			return false;
		} finally {
			if (stage === 'composing') stage = 'idle';
		}
	}
	// Written by compose(), read before the derived map refreshes; kept as a
	// plain variable so an invalid form never fires a request.
	let localErrorsSnapshot: Record<string, string> = {};

	function goToVariables(): void {
		seedVariables();
		step = 'variables';
	}

	async function goToPreview(): Promise<void> {
		if (await compose()) step = 'preview';
	}

	function sleep(ms: number): Promise<void> {
		return new Promise((done) => setTimeout(done, ms));
	}

	// Mirrors `/templates/new`: upload, create, import-poll, activate. The
	// builder only replaces the archive's origin; the import path is shared.
	async function publish(): Promise<void> {
		const base = selectedBase;
		let preview = composed;
		if (!base) return;
		stage = 'publishing';
		failure = null;
		try {
			if (!preview) {
				status = 'Composing the archive…';
				if (!(await compose())) throw new Error(variablesError || 'Compose failed');
				preview = composed;
				if (!preview) throw new Error('Compose produced no archive');
			}
			status = 'Uploading the composed archive…';
			const fileId = (await uploadTemplateArchive(decodeComposeArchive(preview))).id;
			status = 'Creating the template…';
			const trimmed = name.trim();
			const template = await createTemplate({
				name: trimmed,
				provisioner: base.provisioner,
				...(displayName.trim() ? { display_name: displayName.trim() } : {}),
				...(description.trim()
					? { description: description.trim() }
					: { description: base.description }),
			});
			status = 'Publishing the first version…';
			const version = await createTemplateVersion(template.id, {
				file_id: fileId,
				message: `Composed from the ${base.name} base`,
			});
			status = 'Waiting for the import job…';
			const deadline = Date.now() + 300_000;
			let settled = version;
			while (
				settled.job_status !== 'succeeded' &&
				settled.job_status !== 'failed' &&
				settled.job_status !== 'canceled'
			) {
				if (Date.now() > deadline) throw new Error('The import job did not settle in time');
				await sleep(2000);
				settled = await getTemplateVersion(version.id);
			}
			if (settled.job_status !== 'succeeded') {
				throw new Error(
					`The version import ${settled.job_status}; fix the selection and publish again`
				);
			}
			status = 'Activating the version…';
			await activateTemplateVersion(template.id, version.id);
			// Land with the new row's organization identity so the
			// name-addressed route resolves this exact template.
			await goto(
				withTemplateIdentity(
					resolve('/(app)/templates/[name]', { name: trimmed }),
					template.organization_id,
					template.id
				)
			);
		} catch (error) {
			failure = describeError(error);
		} finally {
			stage = 'idle';
			status = '';
		}
	}

	function stepLabel(stepId: WizardStep): string {
		return {
			base: 'Base',
			modules: 'Modules',
			variables: 'Variables',
			preview: 'Preview',
			publish: 'Publish',
		}[stepId];
	}

	function back(): void {
		const previous = WIZARD_STEPS[Math.max(0, stepIndex - 1)];
		step = previous;
		composed = null;
	}

	function valueFor(variable: BuilderVariable): string {
		const raw = values[variable.source]?.[variable.name];
		return raw === undefined || raw === null ? '' : String(raw);
	}

	function errorFor(variable: BuilderVariable): string | undefined {
		const key = `${variable.source}.${variable.name}`;
		return (
			localErrors[key] ?? localErrorsSnapshot[key] ?? serverErrors[`variables.${variable.name}`]
		);
	}
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">Template builder</h1>
	<p class="text-content-muted text-sm">
		Compose a template from a base and optional modules; the wizard previews the files and publishes
		them through the ordinary import path.
	</p>
</div>

{#if disabled}
	<Card class="max-w-2xl p-5">
		<h2 class="text-content text-sm font-medium">The template builder is not enabled</h2>
		<p class="text-content-muted mt-2 text-sm">
			This deployment has the template builder switched off (<span class="font-code text-xs">
				template_builder_enabled
			</span>). Publish a template by uploading files or publishing a starter instead.
		</p>
		<div class="border-line mt-4 flex items-center gap-3 border-t pt-4">
			<Button variant="secondary" onclick={() => void goto(resolve('/(app)/templates/new'))}>
				Publish a template instead
			</Button>
			<a class="text-action text-sm hover:underline" href={resolve('/(app)/templates')}>
				Back to templates
			</a>
		</div>
	</Card>
{:else if bases.isPending}
	<p class="text-content-muted text-sm" role="status">Loading the base catalog…</p>
{:else if bases.error}
	<Card class="max-w-2xl p-5">
		<h2 class="text-content text-sm font-medium">The base catalog is unavailable</h2>
		<p class="text-content-muted mt-2 text-sm">{describeError(bases.error)}</p>
		<Button class="mt-4" variant="secondary" onclick={() => void bases.refetch()}>Retry</Button>
	</Card>
{:else}
	<ol
		class="border-line text-content-muted mb-6 flex flex-wrap gap-x-4 gap-y-1 border-b pb-3 text-sm"
	>
		{#each WIZARD_STEPS as entry, index (entry)}
			<li class={index === stepIndex ? 'text-content font-semibold' : ''}>
				{index + 1}. {stepLabel(entry)}
			</li>
		{/each}
	</ol>

	{#if failure}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">{failure}</p>
	{/if}

	{#if step === 'base'}
		<div class="grid max-w-4xl gap-3 sm:grid-cols-2">
			{#each baseList as entry (entry.id)}
				<Card class="flex flex-col gap-2 p-4">
					<div class="flex items-center justify-between gap-2">
						<span class="text-content text-sm font-medium">{entry.name}</span>
						<span class="border-line text-content-faint rounded-full border px-2 py-0.5 text-xs">
							{entry.os} · {entry.provisioner}
						</span>
					</div>
					<p class="text-content-muted text-sm">{entry.description}</p>
					{#if entry.prerequisites.length > 0}
						<ul class="text-content-faint text-xs">
							{#each entry.prerequisites as prerequisite (prerequisite.id)}
								<li>Requires: {prerequisite.name} — {prerequisite.description}</li>
							{/each}
						</ul>
					{/if}
					<div>
						<Button onclick={() => pickBase(entry.id)}>Choose base</Button>
					</div>
				</Card>
			{/each}
		</div>
	{:else if step === 'modules'}
		<Card class="max-w-3xl p-5">
			<h2 class="text-content text-sm font-medium">
				Modules for the {selectedBase?.name} base
			</h2>
			<p class="text-content-muted mt-1 text-sm">
				Base-included and incompatible modules are hidden. Required modules are added together.
			</p>
			{#if catalog.isPending}
				<p class="text-content-muted mt-4 text-sm" role="status">Loading modules…</p>
			{:else if catalog.error}
				<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
					{describeError(catalog.error)}
				</p>
			{:else}
				<ul class="mt-4 space-y-3">
					{#each offerableModules as entry (entry.id)}
						<li class="border-line rounded-md border p-3">
							<label class="flex items-start gap-3 text-sm">
								<input
									type="checkbox"
									class="mt-0.5"
									checked={selectedIds.includes(entry.id)}
									onchange={(event) => toggleModule(entry, event.currentTarget.checked)}
								/>
								<span>
									<span class="text-content font-medium">{entry.name}</span>
									<span class="text-content-faint ml-2 text-xs">
										{entry.category} · v{entry.version}
									</span>
									<p class="text-content-muted mt-0.5">{entry.description}</p>
									{#if entry.requires.length > 0}
										<p class="text-content-faint mt-0.5 text-xs">
											Requires: {entry.requires.join(', ')}
										</p>
									{/if}
								</span>
							</label>
						</li>
					{/each}
					{#if offerableModules.length === 0}
						<li class="text-content-muted text-sm">
							No optional modules are compatible with this base.
						</li>
					{/if}
				</ul>
			{/if}
			<div class="border-line mt-5 flex items-center gap-3 border-t pt-4">
				<Button onclick={goToVariables}>Edit variables</Button>
				<Button variant="ghost" onclick={back}>Back</Button>
			</div>
		</Card>
	{:else if step === 'variables'}
		<Card class="max-w-3xl p-5">
			<h2 class="text-content text-sm font-medium">Template variables</h2>
			<p class="text-content-muted mt-1 text-sm">
				Values become the archive's declared defaults; leave an optional number blank to keep the
				shipped default.
			</p>
			{#if variablesError}
				<p class="mt-2 text-sm text-[var(--ld-danger)]" role="alert">{variablesError}</p>
			{/if}
			{#if Object.keys(serverErrors).length > 0}
				<ul class="mt-2 space-y-1 text-sm text-[var(--ld-danger)]">
					{#each Object.entries(serverErrors) as [field, detail] (field)}
						<li>{field}: {detail}</li>
					{/each}
				</ul>
			{/if}
			<div class="mt-4 flex flex-col gap-5">
				{#each variableSources as source (source.id)}
					{#if source.variables.length > 0}
						<fieldset class="flex flex-col gap-4">
							<legend class="text-content text-sm font-medium">{source.name}</legend>
							{#each source.variables as variable (variable.name)}
								<label class="flex flex-col gap-1.5 text-sm">
									<span class="text-content-muted">
										{label(variable)}
										{#if isRequired(variable)}
											<span aria-hidden="true">*</span>
										{/if}
										{#if variable.sensitive}
											<span class="text-content-faint text-xs">(sensitive)</span>
										{/if}
									</span>
									{#if variable.options && variable.options.length > 0}
										<select
											class="border-line bg-surface text-content rounded-md border px-3 py-2 text-sm"
											value={valueFor(variable)}
											onchange={(event) => setValue(variable, event.currentTarget.value)}
										>
											{#each variable.options as option (String(option.value))}
												<option value={String(option.value)}>
													{option.name || String(option.value)}
												</option>
											{/each}
										</select>
									{:else if variable.type === 'bool'}
										<input
											type="checkbox"
											checked={valueFor(variable) === 'true'}
											onchange={(event) => setValue(variable, event.currentTarget.checked)}
										/>
									{:else if variable.type === 'number'}
										<Input
											type="number"
											min={variable.minimum}
											max={variable.maximum}
											value={valueFor(variable)}
											oninput={(event) => setValue(variable, event.currentTarget.value)}
										/>
									{:else}
										<input
											class="border-line bg-surface text-content rounded-md border px-3 py-2 text-sm"
											type={variable.sensitive ? 'password' : 'text'}
											value={valueFor(variable)}
											oninput={(event) => setValue(variable, event.currentTarget.value)}
										/>
									{/if}
									{#if variable.description}
										<span class="text-content-faint text-xs">{variable.description}</span>
									{/if}
									{#if errorFor(variable)}
										<span class="text-sm text-[var(--ld-danger)]" role="alert">
											{errorFor(variable)}
										</span>
									{/if}
								</label>
							{/each}
						</fieldset>
					{/if}
				{/each}
			</div>
			<div class="border-line mt-5 flex items-center gap-3 border-t pt-4">
				<Button disabled={!canCompose} onclick={() => void goToPreview()}>
					{stage === 'composing' ? 'Composing…' : 'Preview files'}
				</Button>
				{#if stage !== 'composing'}
					<Button variant="ghost" onclick={back}>Back</Button>
				{/if}
			</div>
		</Card>
	{:else if step === 'preview' && composed}
		<Card class="max-w-4xl p-5">
			<h2 class="text-content text-sm font-medium">Composed archive</h2>
			<p class="text-content-muted mt-1 text-sm">
				sha256 <span class="font-code text-xs">{composed.hash}</span> · base
				{composed.base_id} · modules {composed.module_ids.length > 0
					? composed.module_ids.join(', ')
					: 'none'}
			</p>
			{#if composed.warnings.length > 0}
				<ul class="text-content-muted mt-2 list-disc space-y-1 pl-5 text-sm">
					{#each composed.warnings as warning (warning)}
						<li>{warning}</li>
					{/each}
				</ul>
			{/if}
			<div class="mt-4 flex flex-wrap gap-1.5">
				{#each composed.files as file (file.path)}
					<button
						type="button"
						class="rounded-md border px-2.5 py-1 text-xs {activeFile === file.path
							? 'text-content border-[var(--ld-action)] font-medium'
							: 'border-line text-content-muted'}"
						onclick={() => (activeFile = file.path)}
					>
						{file.path}
					</button>
				{/each}
			</div>
			{#if activeComposeFile}
				<pre
					class="border-line bg-canvas text-content font-code mt-2 max-h-[28rem] overflow-auto rounded-md border p-3 text-xs">{activeComposeFile.content}</pre>
			{/if}
			<div class="border-line mt-5 flex items-center gap-3 border-t pt-4">
				<Button onclick={() => (step = 'publish')}>Continue to publish</Button>
				<Button variant="ghost" onclick={back}>Back</Button>
			</div>
		</Card>
	{:else if step === 'publish'}
		<Card class="max-w-2xl p-5">
			<h2 class="text-content text-sm font-medium">Publish the composed template</h2>
			<p class="text-content-muted mt-1 text-sm">
				Publishing uploads the composed archive, imports the first version, and activates it — the
				same path an upload takes.
			</p>
			<form
				class="mt-4 flex flex-col gap-5"
				onsubmit={(event) => {
					event.preventDefault();
					void publish();
				}}
			>
				<label class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Template name</span>
					<Input
						name="name"
						bind:value={name}
						required
						autocomplete="off"
						placeholder="my-composed"
					/>
					<span class="text-content-faint text-xs">
						Lowercase letters, digits, dashes, and underscores; must start and end alphanumeric.
					</span>
				</label>
				<label class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Display name</span>
					<Input name="display_name" bind:value={displayName} autocomplete="off" />
				</label>
				<label class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Description</span>
					<Input
						name="description"
						bind:value={description}
						autocomplete="off"
						placeholder={selectedBase?.description ?? ''}
					/>
				</label>
				{#if composed && composed.warnings.length > 0}
					<p class="text-content-muted text-xs">
						Compose reported {composed.warnings.length} warning(s); see the preview step.
					</p>
				{/if}
				{#if failure}
					<p class="text-sm text-[var(--ld-danger)]" role="alert">{failure}</p>
				{:else if status}
					<p class="text-content-muted text-sm" role="status">{status}</p>
				{/if}
				<div class="border-line flex items-center gap-3 border-t pt-5">
					<Button type="submit" disabled={!canPublish && stage !== 'publishing'}>
						{stage === 'publishing' ? 'Publishing…' : 'Publish template'}
					</Button>
					{#if stage !== 'publishing'}
						<Button variant="ghost" onclick={back}>Back</Button>
					{/if}
				</div>
			</form>
		</Card>
	{/if}
{/if}
