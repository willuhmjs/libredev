<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import {
		templateByNameQueryOptions,
		templateVersionsQueryOptions,
	} from '$lib/api/queries/templates';
	import { createWorkspaceMutationOptions, workspaceKeys } from '$lib/api/queries/workspaces';
	import { WORKSPACE_NAME_PATTERN } from '$lib/api/workspaces';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { reactiveQuery } from '$lib/query.svelte';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const name = $derived($page.params.name ?? '');
	const template = reactiveQuery(() => templateByNameQueryOptions(name));
	const versions = reactiveQuery(() => templateVersionsQueryOptions($template.data?.id));
	const versionItems = $derived($versions.data ?? []);
	const queryClient = useQueryClient();
	const creation = createMutation(createWorkspaceMutationOptions());

	let versionId = $state('');
	let workspaceName = $state('');
	let submissionError = $state<string | null>(null);
	let nameError = $state<string | null>(null);

	// Default to the active version, else the newest import that already
	// succeeded; the server rejects builds on versions still importing.
	$effect(() => {
		const active = $template.data?.active_version_id ?? '';
		if (!versionItems.some((version) => version.id === versionId)) {
			versionId = active || versionItems.find((v) => v.job_status === 'succeeded')?.id || '';
		}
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
		const tpl = $template.data;
		nameError = validateName(workspaceName);
		if (nameError || !tpl || $creation.isPending) return;

		submissionError = null;
		try {
			const workspace = await $creation.mutateAsync({
				name: workspaceName.trim(),
				template_id: tpl.id,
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
</script>

<QueryState
	pending={$template.isPending}
	error={$template.error}
	hasData={Boolean($template.data)}
	notFound={!$template.data && !$template.isPending && !$template.isError}
	loadingText="Loading template…"
	errorTitle="Template unavailable"
	notFoundTitle="Template not found"
	actionHref="/templates"
	actionLabel="Back to templates"
>
	{#if $template.data}
		{@const tpl = $template.data}
		<div class="mb-6">
			<p class="text-content-muted text-sm">
				<a class="text-action hover:underline" href={resolve('/(app)/templates/[name]', { name })}
					>{tpl.display_name || tpl.name}</a
				>
			</p>
			<h1 class="text-content mt-1 text-lg font-semibold">Create workspace</h1>
			<p class="text-content-muted text-sm">
				Name the workspace and pick a version; the first start build enqueues automatically.
			</p>
		</div>

		<QueryState
			pending={$versions.isPending}
			error={$versions.error}
			hasData={Boolean($versions.data)}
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

					<p class="text-content-faint text-xs">
						Presets and build parameters are not served by the delivered API yet: the create
						endpoint rejects preset ids and no version parameter schema is published. The workspace
						starts with the version's infrastructure defaults.
					</p>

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
						<Button type="submit" loading={$creation.isPending} disabled={!workspaceName.trim()}>
							Create workspace
						</Button>
					</div>
				</form>
			</Card>
		</QueryState>
	{/if}
</QueryState>
