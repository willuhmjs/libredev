<script lang="ts">
	/**
	 * Preset picker and rich-parameter prompts shared by both workspace
	 * creation pages (`/workspaces/new` and the per-template page). The parent
	 * owns the state through the bindable `presetId`/`values` props and builds
	 * the create request with `creationParameterOverrides(descriptors,
	 * selectedPreset, values)`; this component only renders and preselects the
	 * version's declared default preset (never overriding an explicit choice,
	 * including the Custom option).
	 */
	import type { TemplatePreset } from '$lib/api/prebuilds';
	import { parameterBaseline, type ParameterDescriptor } from '$lib/api/parameters';
	import Input from '$lib/components/ui/input.svelte';

	let {
		presets = [],
		descriptors = [],
		showPresets = false,
		presetId = $bindable(''),
		values = $bindable<Record<string, string>>({}),
		baselineValues = {},
		resetKey = '',
		parametersLoaded = false,
		errors = {},
		evaluating = false,
		baselineLabel = 'Default',
		showBaselineValues = false,
		emptyMessage = 'This version declares no build parameters; it starts with its infrastructure defaults.',
		disabled = false,
	}: {
		presets?: TemplatePreset[];
		descriptors?: ParameterDescriptor[];
		showPresets?: boolean;
		presetId?: string;
		values?: Record<string, string>;
		/** Effective values from the build being edited; creation forms leave this empty. */
		baselineValues?: Readonly<Record<string, string>>;
		resetKey?: string;
		parametersLoaded?: boolean;
		/** Per-parameter diagnostics from the latest dynamic evaluation. */
		errors?: Record<string, string>;
		/** True while an evaluation round-trip is in flight. */
		evaluating?: boolean;
		/** Label for the empty select option which restores the baseline. */
		baselineLabel?: string;
		/** Render baselines as input values rather than placeholders (settings forms). */
		showBaselineValues?: boolean;
		emptyMessage?: string;
		disabled?: boolean;
	} = $props();

	const presetItems = $derived(presets);
	const selectedPreset = $derived(presetItems.find((preset) => preset.id === presetId) ?? null);

	// Re-arm the default preselect whenever the parent switches templates.
	let userTouchedPreset = $state(false);
	let previousResetKey: string | undefined;
	$effect(() => {
		if (resetKey !== previousResetKey) {
			previousResetKey = resetKey;
			userTouchedPreset = false;
		}
	});
	$effect(() => {
		if (userTouchedPreset || presetId || !showPresets) return;
		const fallback = presetItems.find((preset) => preset.is_default);
		if (fallback) presetId = fallback.id;
	});

	function selectPreset(id: string): void {
		presetId = id;
		userTouchedPreset = true;
	}

	function displayValue(descriptor: ParameterDescriptor): string {
		const edited = values[descriptor.name];
		if (edited !== undefined) return edited;
		// A sensitive value is write-only in this form. In particular, never
		// use a schema default or a build's redaction marker as a placeholder.
		if (descriptor.sensitive) return '';
		if (baselineValues[descriptor.name] !== undefined) return baselineValues[descriptor.name];
		return parameterBaseline(descriptor, selectedPreset);
	}

	function inputValue(descriptor: ParameterDescriptor): string {
		if (descriptor.sensitive) return values[descriptor.name] ?? '';
		if (showBaselineValues) return displayValue(descriptor);
		return values[descriptor.name] ?? '';
	}

	function optionLabel(option: { value: unknown; name: string }): string {
		return option.name || String(option.value);
	}

	const selectClass =
		'border-line bg-surface text-content h-9 w-full rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none';

	function chooseFromSelect(event: Event, name: string): void {
		const chosen = (event.currentTarget as HTMLSelectElement).value;
		// The empty option means "use the baseline": drop the override entirely
		// so nothing is submitted for this parameter.
		if (chosen === '') delete values[name];
		else values[name] = chosen;
	}
</script>

{#if showPresets && presetItems.length > 0}
	<fieldset class="flex flex-col gap-2 text-sm">
		<legend class="text-content-muted mb-1">Preset</legend>
		<label
			class="border-line bg-surface hover:bg-surface-muted flex items-start gap-2 rounded-md border p-3"
		>
			<input
				type="radio"
				name="preset"
				class="mt-0.5"
				checked={presetId === ''}
				onchange={() => selectPreset('')}
			/>
			<span class="flex flex-col">
				<span class="text-content font-medium">Custom</span>
				<span class="text-content-faint text-xs">
					Start from the version defaults; edit any parameter below.
				</span>
			</span>
		</label>
		{#each presetItems as preset (preset.id)}
			<label
				class="border-line bg-surface hover:bg-surface-muted flex items-start gap-2 rounded-md border p-3"
				data-testid="preset-option"
			>
				<input
					type="radio"
					name="preset"
					class="mt-0.5"
					checked={presetId === preset.id}
					onchange={() => selectPreset(preset.id)}
				/>
				<span class="flex flex-col">
					<span class="text-content flex items-center gap-2 font-medium">
						{preset.name}
						{#if preset.is_default}
							<span class="text-content-faint text-xs">(default)</span>
						{/if}
					</span>
					{#if preset.description}
						<span class="text-content-faint text-xs">{preset.description}</span>
					{/if}
					{#if preset.default_values.length > 0}
						<span class="text-content-faint text-xs">
							Sets {preset.default_values.map((pin) => `${pin.name}=${pin.value}`).join(', ')}
						</span>
					{/if}
				</span>
			</label>
		{/each}
		{#if selectedPreset && selectedPreset.default_values.length > 0}
			<span class="text-content-faint text-xs">
				A matching warm instance is claimed when one is ready; otherwise the preset's values build a
				fresh workspace.
			</span>
		{/if}
	</fieldset>
{/if}

{#if descriptors.length > 0}
	<fieldset class="flex flex-col gap-4 text-sm" {disabled} aria-busy={evaluating}>
		<legend class="text-content-muted mb-1 flex items-center gap-2">
			Parameters
			{#if evaluating}
				<span class="text-content-faint text-xs" data-testid="parameters-evaluating" role="status">
					updating…
				</span>
			{/if}
		</legend>
		{#each descriptors as descriptor, index (descriptor.name)}
			{@const fieldId = `parameter-field-${index}`}
			{@const errorId = `${fieldId}-error`}
			{@const descriptionId = `${fieldId}-description`}
			{@const patternId = `${fieldId}-pattern`}
			{@const describedBy =
				[
					descriptor.description ? descriptionId : '',
					descriptor.patternErrorMessage ? patternId : '',
					errors[descriptor.name] ? errorId : '',
				]
					.filter(Boolean)
					.join(' ') || undefined}
			<label class="flex flex-col gap-1.5" for={fieldId}>
				<span class="text-content-muted flex items-center gap-2">
					{descriptor.title}
					{#if descriptor.required}
						<span class="text-[var(--ld-danger)]" aria-label="required">*</span>
					{/if}
					{#if descriptor.sensitive}
						<span class="text-content-faint text-xs">sensitive</span>
					{/if}
					{#if descriptor.ephemeral}
						<span class="text-content-faint text-xs">not stored after the build</span>
					{/if}
				</span>
				{#if !descriptor.sensitive && descriptor.options.length > 0}
					<select
						id={fieldId}
						class={selectClass}
						name={`parameter-${descriptor.name}`}
						value={displayValue(descriptor)}
						required={descriptor.required}
						aria-invalid={Boolean(errors[descriptor.name])}
						aria-describedby={describedBy}
						onchange={(event) => chooseFromSelect(event, descriptor.name)}
					>
						<option value="">
							{baselineLabel} ({displayValue(descriptor) || 'none'})
						</option>
						{#each descriptor.options as option (String(option.value))}
							<option value={String(option.value)}>{optionLabel(option)}</option>
						{/each}
					</select>
				{:else if !descriptor.sensitive && descriptor.type === 'boolean'}
					<select
						id={fieldId}
						class={selectClass}
						name={`parameter-${descriptor.name}`}
						value={displayValue(descriptor)}
						required={descriptor.required}
						aria-invalid={Boolean(errors[descriptor.name])}
						aria-describedby={describedBy}
						onchange={(event) => chooseFromSelect(event, descriptor.name)}
					>
						<option value="">
							{baselineLabel} ({displayValue(descriptor) || 'false'})
						</option>
						<option value="true">true</option>
						<option value="false">false</option>
					</select>
				{:else}
					<Input
						id={fieldId}
						name={`parameter-${descriptor.name}`}
						type={descriptor.sensitive
							? 'password'
							: descriptor.type === 'number'
								? 'number'
								: 'text'}
						autocomplete={descriptor.sensitive ? 'new-password' : 'off'}
						min={descriptor.minimum}
						max={descriptor.maximum}
						placeholder={descriptor.sensitive
							? ''
							: displayValue(descriptor) || (descriptor.type === 'array' ? 'a, b, c' : '')}
						value={inputValue(descriptor)}
						required={descriptor.required}
						aria-invalid={Boolean(errors[descriptor.name])}
						aria-describedby={describedBy}
						oninput={(event) => {
							values[descriptor.name] = (event.currentTarget as HTMLInputElement).value;
						}}
					/>
				{/if}
				{#if descriptor.description}
					<span id={descriptionId} class="text-content-faint text-xs">
						{descriptor.description}
					</span>
				{/if}
				{#if descriptor.patternErrorMessage}
					<span id={patternId} class="text-content-faint text-xs">
						{descriptor.patternErrorMessage}
					</span>
				{/if}
				{#if errors[descriptor.name]}
					<span
						id={errorId}
						class="text-xs text-[var(--ld-danger)]"
						role="alert"
						data-testid={`parameter-error-${descriptor.name}`}
					>
						{errors[descriptor.name]}
					</span>
				{/if}
			</label>
		{/each}
	</fieldset>
{:else if parametersLoaded}
	<p class="text-content-faint text-xs">{emptyMessage}</p>
{/if}
