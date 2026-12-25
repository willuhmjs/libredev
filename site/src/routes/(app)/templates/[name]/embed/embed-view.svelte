<script lang="ts">
	import type { TemplateRecord } from '$lib/api/templates';
	import type { ParameterDescriptor, ParameterDiagnostic } from '$lib/api/parameters';
	import Button from '$lib/components/ui/button.svelte';
	import WorkspaceCreationParameters from '$lib/components/workspace-creation-parameters.svelte';
	import {
		buildEmbedButtonUrl,
		buildEmbedMarkdown,
		copyEmbedMarkdown,
		EMBED_ASSET_PATH,
		EMBED_IMAGE_ALT_TEXT,
		testEmbedButtonUrl,
		type EmbedMode,
	} from './embed';

	let {
		template,
		origin,
		workspacePath,
		descriptors = [],
		values = $bindable<Record<string, string>>({}),
		errors = {},
		warnings = [],
		evaluating = false,
		parametersLoaded = false,
		evaluationError = '',
	}: {
		template: TemplateRecord;
		origin: string;
		workspacePath: string;
		descriptors?: ParameterDescriptor[];
		values?: Record<string, string>;
		errors?: Record<string, string>;
		warnings?: readonly ParameterDiagnostic[];
		evaluating?: boolean;
		parametersLoaded?: boolean;
		evaluationError?: string;
	} = $props();

	let mode = $state<EmbedMode>('manual');
	let copyState = $state<'idle' | 'copied' | 'fallback'>('idle');

	const urlOptions = $derived({
		origin,
		workspacePath,
		organizationId: template.organization_id,
		templateId: template.id,
		descriptors,
		values,
	});
	const buttonUrl = $derived(buildEmbedButtonUrl({ ...urlOptions, mode }));
	// Keep this override in the view as well as in the helper: the test action
	// can never accidentally inherit Automatic mode from the author controls.
	const testUrl = $derived(testEmbedButtonUrl({ ...urlOptions, mode }));
	const markdown = $derived(buildEmbedMarkdown(origin, buttonUrl));
	const hasErrors = $derived(Object.keys(errors).length > 0);
	const unmappedErrors = $derived(
		Object.entries(errors).filter(
			([field]) => !descriptors.some((descriptor) => descriptor.name === field)
		)
	);
	const canCopy = $derived(parametersLoaded && !evaluating && !hasErrors && !evaluationError);

	// A copied status belongs to the exact Markdown that was copied, not to a
	// later edit of a parameter or a mode change.
	$effect(() => {
		void markdown;
		copyState = 'idle';
	});

	async function copyMarkdown(): Promise<void> {
		const text = markdown;
		const copied = await copyEmbedMarkdown(text, globalThis.navigator?.clipboard);
		if (text === markdown) copyState = copied ? 'copied' : 'fallback';
	}
</script>

<div class="grid gap-6 xl:grid-cols-[minmax(0,1fr)_minmax(18rem,0.8fr)]">
	<section class="flex flex-col gap-5" aria-labelledby="embed-settings-heading">
		<div>
			<h2 id="embed-settings-heading" class="text-content text-sm font-semibold">
				Workspace creation mode
			</h2>
			<p class="text-content-muted mt-1 text-sm">
				Choose what happens when someone uses the button you publish.
			</p>
		</div>

		<fieldset class="flex flex-col gap-3" aria-describedby="embed-mode-help">
			<legend class="sr-only">Workspace creation mode</legend>
			<label class="border-line bg-surface flex items-start gap-3 rounded-md border p-3">
				<input type="radio" name="embed-mode" value="manual" bind:group={mode} />
				<span>
					<span class="text-content block text-sm font-medium">Manual</span>
					<span class="text-content-muted block text-xs">
						Open the creation form with the supplied values so the recipient can review them.
					</span>
				</span>
			</label>
			<label class="border-line bg-surface flex items-start gap-3 rounded-md border p-3">
				<input type="radio" name="embed-mode" value="auto" bind:group={mode} />
				<span>
					<span class="text-content block text-sm font-medium">Automatic</span>
					<span class="text-content-muted block text-xs">
						Ask the creation flow to create the workspace without displaying the form.
					</span>
				</span>
			</label>
			<p id="embed-mode-help" class="text-content-faint text-xs">
				The Test action always uses Manual mode, even when Automatic is selected. Testing never
				automatically creates a workspace.
			</p>
		</fieldset>

		{#if evaluationError}
			<div
				class="rounded-md border border-[var(--ld-danger)] p-3 text-sm text-[var(--ld-danger)]"
				role="alert"
				data-testid="embed-evaluation-error"
			>
				<p class="font-medium">Parameter validation unavailable</p>
				<p class="mt-1">{evaluationError}</p>
			</div>
		{/if}

		{#if unmappedErrors.length > 0}
			<div
				class="rounded-md border border-[var(--ld-danger)] p-3 text-sm text-[var(--ld-danger)]"
				role="alert"
				data-testid="embed-validation-errors"
			>
				<p class="font-medium">Parameter validation errors</p>
				<ul class="mt-2 flex flex-col gap-1">
					{#each unmappedErrors as [field, message] (field)}
						<li><span class="font-code">{field || 'parameters'}</span>: {message}</li>
					{/each}
				</ul>
			</div>
		{/if}

		{#if warnings.length > 0}
			<div
				class="rounded-md border border-line p-3 text-sm"
				role="status"
				aria-live="polite"
				data-testid="embed-diagnostics"
			>
				<p class="text-content font-medium">Parameter diagnostics</p>
				<ul class="text-content-muted mt-2 flex flex-col gap-1">
					{#each warnings as warning, index (index)}
						<li>
							<span class="font-code">{warning.field || 'parameters'}</span>: {warning.message}
						</li>
					{/each}
				</ul>
			</div>
		{/if}

		{#if evaluating}
			<p class="text-content-muted text-sm" role="status" data-testid="embed-evaluating">
				Validating parameters…
			</p>
		{/if}

		<WorkspaceCreationParameters
			{descriptors}
			bind:values={values}
			resetKey={`${template.id}:${template.active_version_id ?? ''}`}
			{parametersLoaded}
			{errors}
			{evaluating}
			showPresets={false}
		/>

		<div class="flex flex-wrap items-center gap-3">
			{#if evaluating || !parametersLoaded}
				<Button loading={evaluating} disabled={!parametersLoaded}>Test</Button>
			{:else}
				<a
					class="bg-action text-action-contrast hover:bg-action-hover inline-flex h-9 items-center justify-center rounded-md px-4 text-sm font-medium focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
					href={testUrl}
					target="_blank"
					rel="noreferrer"
					data-testid="embed-test-link"
				>
					Test in manual mode
				</a>
			{/if}
			<span class="text-content-faint text-xs">Opens a new tab; no automatic create during testing.</span>
		</div>
	</section>

	<section class="flex flex-col gap-4" aria-labelledby="embed-preview-heading">
		<div>
			<h2 id="embed-preview-heading" class="text-content text-sm font-semibold">Button preview</h2>
			<p class="text-content-muted mt-1 text-sm">
				Copy the Markdown into your README or documentation.
			</p>
		</div>

		<div class="border-line bg-surface flex min-h-28 items-center justify-center rounded-lg border p-5">
			<img src={EMBED_ASSET_PATH} alt={EMBED_IMAGE_ALT_TEXT} class="max-w-full" />
		</div>
		<p class="text-content-faint text-xs">
			Organization <span class="font-code">{template.organization_id}</span> · template
			<span class="font-code">{template.id}</span>
		</p>

		<Button variant="outline" disabled={!canCopy} onclick={() => void copyMarkdown()}>
			{copyState === 'copied' ? 'Copied Markdown' : 'Copy button Markdown'}
		</Button>
		{#if copyState === 'copied'}
			<p class="text-content-muted text-sm" role="status">Markdown copied.</p>
		{:else if copyState === 'fallback'}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">
				Clipboard access is unavailable. Select the Markdown below and copy it manually.
			</p>
		{/if}
		{#if hasErrors || evaluationError}
			<p class="text-content-faint text-xs" role="status">
				Resolve parameter errors before copying an embed button.
			</p>
		{/if}

		<label class="flex flex-col gap-1.5 text-sm" for="embed-markdown">
			<span class="text-content-muted">Markdown (manual copy fallback)</span>
			<textarea
				id="embed-markdown"
				class="border-line bg-surface text-content font-code min-h-32 rounded-md border px-3 py-2 text-xs"
				readonly
				rows="6"
				onfocus={(event) => event.currentTarget.select()}
			>{markdown}</textarea>
		</label>
		<p class="text-content-faint text-xs">
			Sensitive, credential-like, and ephemeral parameter values are never included in copied URLs or
			Markdown.
		</p>
	</section>
</div>
