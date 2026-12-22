<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import {
		templateExamplesQueryOptions,
		templateVersionsQueryOptions,
		templatesQueryOptions,
	} from '$lib/api/queries/templates';
	import { createWorkspaceMutationOptions, workspaceKeys } from '$lib/api/queries/workspaces';
	import { WORKSPACE_NAME_PATTERN } from '$lib/api/workspaces';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { CONTROL_PLANE_DESCRIPTION, CONTROL_PLANE_TITLE } from '$lib/status';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const templates = reactiveQuery(templatesQueryOptions);
	const examples = reactiveQuery(templateExamplesQueryOptions);
	const templateItems = $derived($templates.data?.items ?? []);
	const exampleItems = $derived($examples.data?.examples ?? []);

	const queryClient = useQueryClient();
	const creation = createMutation(createWorkspaceMutationOptions());

	let templateId = $state('');
	let versionId = $state('');
	let workspaceName = $state('');
	let submissionError = $state<string | null>(null);
	let nameError = $state<string | null>(null);

	const selectedTemplate = $derived(templateItems.find((tpl) => tpl.id === templateId) ?? null);
	const versions = reactiveQuery(() => templateVersionsQueryOptions(selectedTemplate?.id));
	const versionItems = $derived($versions.data ?? []);

	// Keep the picked version valid when the template changes: prefer the
	// active version, else the newest import that already succeeded.
	$effect(() => {
		const active = selectedTemplate?.active_version_id ?? '';
		if (!versionItems.some((version) => version.id === versionId)) {
			versionId = active || versionItems.find((v) => v.job_status === 'succeeded')?.id || '';
		}
	});

	const canSubmit = $derived(
		Boolean(templateId && workspaceName.trim() && !nameError && !$creation.isPending)
	);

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
		if (nameError || !selectedTemplate || $creation.isPending) return;
		submissionError = null;
		try {
			const workspace = await $creation.mutateAsync({
				name: workspaceName.trim(),
				template_id: selectedTemplate.id,
				...(versionId ? { template_version_id: versionId } : {}),
				parameters: [],
			});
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
		$templates.error instanceof ApiError &&
			($templates.error.status === 404 ||
				$templates.error.status === 503 ||
				$templates.error.status === 0)
	);
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">Create workspace</h1>
	<p class="text-content-muted text-sm">
		Pick a template and version, name the workspace, and the first start build enqueues
		automatically.
	</p>
</div>

<QueryState
	pending={$templates.isPending}
	error={$templates.error}
	hasData={Boolean($templates.data)}
	empty={templateItems.length === 0}
	loadingText="Loading templates…"
	errorTitle={listUnavailable ? CONTROL_PLANE_TITLE : 'Templates unavailable'}
	errorDescription={listUnavailable ? CONTROL_PLANE_DESCRIPTION : undefined}
	notFoundTitle={CONTROL_PLANE_TITLE}
	notFoundDescription={CONTROL_PLANE_DESCRIPTION}
	emptyTitle="No templates published yet"
	emptyDescription="A first template is published with the templates push flow; starter previews are listed below."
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
				}}
			>
				<option value="">Choose a template…</option>
				{#each templateItems as tpl (tpl.id)}
					<option value={tpl.id}>{tpl.display_name || tpl.name}</option>
				{/each}
			</select>
		</label>

		{#if selectedTemplate}
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Version</span>
				<select
					class="border-line bg-surface text-content h-9 w-full rounded-md border px-3 text-sm focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
					name="version"
					bind:value={versionId}
				>
					<option value="">Template default (active version)</option>
					{#each versionItems as version (version.id)}
						<option value={version.id} disabled={version.job_status !== 'succeeded'}>
							{version.name}{version.id === selectedTemplate.active_version_id ? ' (active)' : ''} - import
							{version.job_status}{version.archived ? ' - archived' : ''}
						</option>
					{/each}
				</select>
				<span class="text-content-faint text-xs">
					Versions whose import job has not succeeded cannot start a build; the server rejects them
					with a conflict.
				</span>
			</label>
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

		{#if submissionError}
			<p class="text-sm text-[var(--ld-danger)]" role="alert">{submissionError}</p>
		{/if}

		<div class="flex justify-end gap-2">
			<Button variant="outline" onclick={() => void goto(resolve('/(app)/workspaces'))}>
				Cancel
			</Button>
			<Button type="submit" loading={$creation.isPending} disabled={!canSubmit}>
				Create workspace
			</Button>
		</div>
	</form>
</QueryState>

<section class="mt-10 max-w-2xl">
	<h2 class="text-content text-sm font-semibold">Starter templates</h2>
	<p class="text-content-muted mt-1 text-sm">
		Embedded starters served by the delivered examples API. Publishing a starter as your first
		template runs through the template publish flow (file upload or example push plus its import
		job), which lands separately from this form.
	</p>
	<QueryState
		pending={$examples.isPending}
		error={$examples.error}
		hasData={Boolean($examples.data)}
		empty={exampleItems.length === 0}
		loadingText="Loading starters…"
		errorTitle="Starter catalog unavailable"
		emptyTitle="No starters shipped"
	>
		<ul class="mt-3 space-y-3">
			{#each exampleItems as example (example.id)}
				<li>
					<Card class="p-4">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<span class="text-content text-sm font-medium">{example.name}</span>
							<span class="font-code text-content-faint text-xs">{example.path}</span>
						</div>
						<p class="text-content-muted mt-1 text-sm">{example.description}</p>
						<div class="mt-2 flex gap-1.5">
							{#each example.tags as tag (tag)}
								<span
									class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs"
								>
									{tag}
								</span>
							{/each}
						</div>
					</Card>
				</li>
			{/each}
		</ul>
	</QueryState>
</section>
