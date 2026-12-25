<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import {
		templateKeys,
		templateVersionVariablesQueryOptions,
		templateVersionsQueryOptions,
	} from '$lib/api/queries/templates';
	import type { User } from '$lib/api/types.gen';
	import { publishTemplateVersion } from '$lib/api/templates';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Button from '$lib/components/ui/button.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { useTemplateIdentity } from '$lib/template-identity.svelte';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const identity = useTemplateIdentity($page.data.me as User | null | undefined);
	const name = $derived(identity.name);
	// Publishing a variable update mutates the RESOLVED row
	// (`publishTemplateVersion(currentTemplate.id, …)`); strict
	// organization-scoped resolution keeps it on the intended template.
	const template = reactiveQuery(() => identity.byName());
	const versions = reactiveQuery(() => templateVersionsQueryOptions(template.data?.id));
	const activeVersion = $derived(
		(versions.data ?? []).find((version) => version.id === template.data?.active_version_id)
	);
	const variables = reactiveQuery(() =>
		templateVersionVariablesQueryOptions(template.data?.id, activeVersion?.id)
	);
	const variableList = $derived(variables.data ?? []);
	const queryClient = useQueryClient();

	let values = $state<Record<string, string>>({});
	let loadedVersionId = $state('');
	let versionName = $state('');
	let message = $state('');
	let stage = $state<'idle' | 'working'>('idle');
	let status = $state('');
	let failure = $state<string | null>(null);
	let published = $state<{ id: string; name: string } | null>(null);

	// Initialize once per active version. Refetches of the same version must not
	// erase edits that are already in progress.
	$effect(() => {
		const data = variables.data;
		const versionId = activeVersion?.id;
		if (data && versionId && loadedVersionId !== versionId) {
			values = Object.fromEntries(
				data.map((variable) => [
					variable.name,
					variable.sensitive
						? ''
						: variable.value || (variable.type === 'bool' ? variable.default_value : ''),
				])
			);
			loadedVersionId = versionId;
		}
	});

	function describeError(error: unknown): string {
		if (error instanceof ApiError) {
			const field = error.validations?.[0];
			return field ? `${field.field}: ${field.detail}` : (error.detail ?? error.message);
		}
		return error instanceof Error ? error.message : 'Could not save template variables.';
	}

	function validate(): string | null {
		for (const variable of variableList) {
			const value = values[variable.name] ?? '';
			if (variable.required && !value && !(variable.sensitive && variable.has_value)) {
				return `${variable.name} is required.`;
			}
			if (variable.type === 'bool' && value && value !== 'true' && value !== 'false') {
				return `${variable.name} must be true or false.`;
			}
		}
		return null;
	}

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		const currentTemplate = template.data;
		const currentVersion = activeVersion;
		if (!currentTemplate || !currentVersion?.source_file_id || stage === 'working') return;
		const validationError = validate();
		if (validationError) {
			failure = validationError;
			return;
		}

		const variableValues = Object.fromEntries(
			variableList.flatMap((variable) => {
				const value = values[variable.name] ?? '';
				// The server inherits the previous explicit sensitive value when the
				// replacement is omitted; redacted values never round-trip to it.
				return variable.sensitive && !value ? [] : [[variable.name, value]];
			})
		);
		stage = 'working';
		failure = null;
		published = null;
		try {
			const result = await publishTemplateVersion(
				currentTemplate.id,
				{
					file_id: currentVersion.source_file_id,
					...(versionName.trim() ? { name: versionName.trim() } : {}),
					message: message.trim() || 'Update classic template variables',
					inherit_variables_from_version_id: currentVersion.id,
					variable_values: variableValues,
				},
				{ onStatus: (next) => (status = next) }
			);
			published = { id: result.version.id, name: result.version.name || result.version.id };
			versionName = '';
			message = '';
			await queryClient.invalidateQueries({ queryKey: templateKeys.all });
		} catch (error) {
			failure = describeError(error);
		} finally {
			stage = 'idle';
			status = '';
		}
	}
</script>

<h2 class="text-content text-base font-semibold">Variables</h2>
<p class="text-content-muted mt-1 text-sm">
	Set classic Terraform input variables for {name}. Saving imports and activates a new version; the
	existing version remains immutable.
</p>
<p class="text-content-faint mt-2 max-w-3xl text-xs">
	These are variables declared by Terraform <code>variable</code> blocks. Rich parameters declared
	by <code>data.libredev_parameter</code> have per-version JSON Schemas, and workspace build parameters
	are effective build inputs; neither is duplicated or edited on this page.
</p>

{#if template.data}
	{#if versions.isPending}
		<p class="text-content-muted mt-5 text-sm" role="status">Loading the active version…</p>
	{:else if versions.isError}
		<div class="mt-5">
			<EmptyState
				title="Versions unavailable"
				description={versions.error?.message ?? 'Could not load the active version.'}
			/>
		</div>
	{:else if !activeVersion}
		<div class="mt-5">
			<EmptyState
				title="No active version"
				description="Publish and activate a template version before setting its classic variables."
			>
				<a
					class="text-action text-sm hover:underline"
					href={identity.withIdentity(
					resolve('/(app)/templates/[name]/versions', { name })
				)}
				>
					View versions
				</a>
			</EmptyState>
		</div>
	{:else}
		<p class="text-content-muted mt-4 text-sm">
			Editing values from version
			<a
				class="text-action font-code text-xs hover:underline"
				href={identity.withIdentity(
					resolve('/(app)/templates/[name]/versions/[num]', {
						name,
						num: activeVersion.name || activeVersion.id,
					})
				)}
			>
				{activeVersion.name || activeVersion.id}
			</a>.
		</p>

		{#if variables.isPending}
			<p class="text-content-muted mt-5 text-sm" role="status">Loading classic variables…</p>
		{:else if variables.isError}
			<div class="mt-5">
				<EmptyState
					title="Variables unavailable"
					description={`${variables.error?.message ?? 'Could not load classic variables.'} You need permission to manage this template to edit its variables.`}
				/>
			</div>
		{:else if variableList.length === 0}
			<div class="mt-5">
				<EmptyState
					title="No classic variables"
					description="This version declares no classic Terraform input variables. Rich parameter schemas and workspace build values are separate and are not shown here."
				>
					<a
						class="text-action text-sm hover:underline"
						href={identity.withIdentity(
							resolve('/(app)/templates/[name]/versions/[num]/edit', {
								name,
								num: activeVersion.name || activeVersion.id,
							})
						)}
					>
						Edit template source
					</a>
				</EmptyState>
			</div>
		{:else}
			<form class="mt-5 flex flex-col gap-5" onsubmit={submit}>
				{#each variableList as variable, index (variable.name)}
					<section class="border-line bg-surface rounded-lg border p-4">
						<div class="mb-3">
							<label class="text-content text-sm font-medium" for={`classic-variable-${index}`}>
								{variable.name}{variable.required ? ' *' : ''}
							</label>
							{#if variable.description}
								<p class="text-content-muted mt-1 text-sm">{variable.description}</p>
							{/if}
							<p class="text-content-faint font-code mt-1 text-xs">{variable.type}</p>
						</div>
						{#if variable.type === 'bool'}
							<select
								id={`classic-variable-${index}`}
								class="border-line bg-surface text-content h-9 w-full rounded-md border px-3 text-sm"
								bind:value={values[variable.name]}
								disabled={stage === 'working'}
								required={variable.required && !variable.has_value}
							>
								<option value="">Select a value</option>
								<option value="true">True</option>
								<option value="false">False</option>
							</select>
						{:else}
							<Input
								id={`classic-variable-${index}`}
								type={variable.type === 'number'
									? 'number'
									: variable.sensitive
										? 'password'
										: 'text'}
								step={variable.type === 'number' ? 'any' : undefined}
								bind:value={values[variable.name]}
								disabled={stage === 'working'}
								required={variable.required && !(variable.sensitive && variable.has_value)}
								autocomplete={variable.sensitive ? 'new-password' : 'off'}
								placeholder={variable.sensitive
									? 'Leave blank to keep the current value'
									: variable.default_value}
							/>
						{/if}
						{#if variable.sensitive}
							<p class="text-content-faint mt-2 text-xs">
								Sensitive values are redacted. Leave blank to keep the current value{variable.has_value
									? ''
									: ' (no current value is stored)'}.
							</p>
						{/if}
					</section>
				{/each}

				<section class="border-line rounded-lg border p-4">
					<h3 class="text-content text-sm font-medium">New version</h3>
					<div class="mt-3 grid gap-4 md:grid-cols-2">
						<label class="flex flex-col gap-1.5 text-sm">
							<span class="text-content-muted">Version name (optional)</span>
							<Input
								bind:value={versionName}
								disabled={stage === 'working'}
								placeholder="Auto-generated"
								autocomplete="off"
							/>
						</label>
						<label class="flex flex-col gap-1.5 text-sm">
							<span class="text-content-muted">Message</span>
							<Input
								bind:value={message}
								disabled={stage === 'working'}
								placeholder="Update classic template variables"
								autocomplete="off"
							/>
						</label>
					</div>
				</section>

				{#if failure}
					<p class="text-sm text-[var(--ld-danger)]" role="alert">{failure}</p>
				{:else if status}
					<p class="text-content-muted text-sm" role="status">{status}</p>
				{/if}
				{#if published}
					<p class="text-sm text-[var(--ld-success)]" role="status">
						Variables saved and version activated.
						<a
							class="text-action hover:underline"
							href={identity.withIdentity(
								resolve('/(app)/templates/[name]/versions/[num]', {
									name,
									num: published.name,
								})
							)}
						>
							View {published.name}
						</a>.
					</p>
				{/if}

				<div class="border-line flex items-center gap-3 border-t pt-5">
					<Button
						type="submit"
						loading={stage === 'working'}
						disabled={!activeVersion.source_file_id || stage === 'working'}
					>
						{stage === 'working' ? 'Saving…' : 'Save and publish new version'}
					</Button>
					<a
						class="text-action text-sm hover:underline"
						href={identity.withIdentity(
							resolve('/(app)/templates/[name]/versions/[num]/edit', {
								name,
								num: activeVersion.name || activeVersion.id,
							})
						)}
					>
						Edit source instead
					</a>
				</div>
			</form>
		{/if}
	{/if}
{:else if identity.resolving}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading template…</p>
{:else if identity.missing}
	<div class="mt-5">
		<EmptyState
			title="No organization selected"
			description="This template address needs an organization to resolve. Pick one in the organization switcher, or open the template from the templates list."
		/>
	</div>
{:else if template.isPending}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading template…</p>
{:else if template.isError}
	<div class="mt-5">
		<EmptyState
			title="Template unavailable"
			description={template.error?.message ?? 'Could not load this template.'}
		/>
	</div>
{:else}
	<div class="mt-5">
		<EmptyState
			title="Template not found"
			description="No template with this name exists in the selected organization."
		/>
	</div>
{/if}
