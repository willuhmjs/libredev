<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { ApiError } from '$lib/api/client';
	import { templateExamplesQueryOptions } from '$lib/api/queries/templates';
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
	import ProvisionerTagsEditor from '$lib/components/provisioner-tags-editor.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import {
		findTemplateExample,
		starterTemplateDraft,
		workspaceCreationHref,
	} from '$lib/template-starters';
	import { withTemplateIdentity } from '$lib/template-identity';
	import { buildTar, normalizeArchivePaths } from '$lib/templates-archive';
	import { reactiveQuery } from '$lib/query.svelte';

	const NAME_PATTERN = /^[a-z0-9]$|^[a-z0-9][a-z0-9_-]{0,62}[a-z0-9]$/;

	// Starter lane: `?starter=<exampleId>` comes from the Templates page
	// catalog. The server ships the embedded starter bytes on an `example_id`
	// push, so no upload happens and publishing continues into workspace
	// creation with the freshly activated template selected.
	const starterId = $derived($page.url.searchParams.get('starter') ?? '');
	const examples = reactiveQuery(templateExamplesQueryOptions);
	const starter = $derived(findTemplateExample(examples.data?.examples, starterId || null));

	let name = $state('');
	let displayName = $state('');
	let description = $state('');
	let files = $state<File[]>([]);
	let stage = $state<'idle' | 'working'>('idle');
	let status = $state('');
	let failure = $state<string | null>(null);
	let draftApplied = $state(false);
	// Exact wire value from the tag editor: `undefined` omits the field
	// (server inherits), a map — including `{}` — overrides inheritance.
	let provisionerTags = $state<Record<string, string> | undefined>(undefined);
	let tagProblems = $state<string[]>([]);
	// Server-side `provisioner_tags.*` refusal (e.g. a spoofed reserved
	// `owner`), surfaced inline by the editor instead of the generic banner.
	let tagError = $state<string | null>(null);

	/** Extract the tag-intake field refusal from an API error, if any. */
	function tagValidationError(error: unknown): string | null {
		if (error instanceof ApiError) {
			const refusal = error.validations?.find((problem) =>
				problem.field.startsWith('provisioner_tags')
			);
			if (refusal) return `${refusal.field}: ${refusal.detail}`;
		}
		return null;
	}

	const selectedNames = $derived(normalizeArchivePaths(files));
	const canPublish = $derived(
		NAME_PATTERN.test(name.trim()) &&
			stage === 'idle' &&
			tagProblems.length === 0 &&
			(starterId ? Boolean(starter) : files.length > 0)
	);

	// Prefill the form once from the starter, without overwriting edits.
	$effect(() => {
		const example = starter;
		if (!example || draftApplied) return;
		const draft = starterTemplateDraft(example);
		if (!name) name = draft.name;
		if (!displayName) displayName = draft.display_name;
		if (!description) description = draft.description;
		draftApplied = true;
	});

	function describeError(error: unknown): string {
		if (error instanceof ApiError) {
			const field = error.validations?.[0];
			return field ? `${field.field}: ${field.detail}` : (error.detail ?? error.message);
		}
		return error instanceof Error ? error.message : 'Publishing failed';
	}

	function sleep(ms: number): Promise<void> {
		return new Promise((resolve) => setTimeout(resolve, ms));
	}

	async function publish(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		const example = starter;
		if (!canPublish) return;
		stage = 'working';
		failure = null;
		tagError = null;
		try {
			let fileId = '';
			if (!example) {
				const entries = await Promise.all(
					files.map(async (file, index) => ({
						path: selectedNames[index],
						data: new Uint8Array(await file.arrayBuffer()),
					}))
				);
				status = 'Building the template archive…';
				const archive = buildTar(entries);
				status = 'Uploading the archive…';
				fileId = (await uploadTemplateArchive(archive)).id;
			}
			status = 'Creating the template…';
			const trimmed = name.trim();
			const template = await createTemplate({
				name: trimmed,
				...(displayName.trim() ? { display_name: displayName.trim() } : {}),
				...(description.trim() ? { description: description.trim() } : {}),
			});
			status = 'Publishing the first version…';
			const tagFields = provisionerTags ? { provisioner_tags: provisionerTags } : {};
			const version = example
				? await createTemplateVersion(template.id, {
						example_id: example.id,
						message: `Published from the ${example.name} starter`,
						...tagFields,
					})
				: await createTemplateVersion(template.id, {
						file_id: fileId,
						message: 'Published from the web UI',
						...tagFields,
					});
			status = 'Waiting for the import job…';
			const deadline = Date.now() + 300_000;
			let jobStatus = version.job_status;
			let settled = version;
			while (jobStatus !== 'succeeded' && jobStatus !== 'failed' && jobStatus !== 'canceled') {
				if (Date.now() > deadline) throw new Error('The import job did not settle in time');
				await sleep(2000);
				settled = await getTemplateVersion(version.id);
				jobStatus = settled.job_status;
			}
			if (jobStatus !== 'succeeded') {
				throw new Error(`The version import ${jobStatus}; fix the template and publish again`);
			}
			status = 'Activating the version…';
			await activateTemplateVersion(template.id, version.id);
			if (example) {
				// Continue the starter flow: workspace creation opens with this
				// template already selected.
				await goto(resolve(workspaceCreationHref(template.id)));
				return;
			}
			// Land on the new template WITH its organization identity so the
			// name-addressed route resolves this exact row, not a same-named
			// template in another organization.
			await goto(
				withTemplateIdentity(
					resolve('/(app)/templates/[name]', { name: trimmed }),
					template.organization_id,
					template.id
				)
			);
		} catch (error) {
			tagError = tagValidationError(error);
			// The editor surfaces tag refusals inline; everything else stays
			// in the generic banner.
			failure = tagError ? null : describeError(error);
			stage = 'idle';
			status = '';
		}
	}
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">
		{starter ? `Publish the ${starter.name} starter` : 'New template'}
	</h1>
	<p class="text-content-muted text-sm">
		{#if starter}
			Publishing imports the shipped starter files and activates the first version; then workspace
			creation opens with this template selected.
		{:else}
			Upload the template directory; publishing runs the import and activates the first version.
		{/if}
	</p>
</div>

{#if starterId && !starter}
	<QueryState
		pending={examples.isPending}
		error={examples.error}
		hasData={Boolean(examples.data)}
		notFound={!examples.isPending && !examples.error && Boolean(examples.data)}
		loadingText="Loading starter…"
		loadingVariant="form"
		loadingRows={2}
		onRetry={() => void examples.refetch()}
		errorTitle="Starter catalog unavailable"
		errorDescription="The starter could not be verified against the shipped catalog. Try again."
		notFoundTitle="Starter not found"
		notFoundDescription="This starter is not in the shipped catalog. Publish a template by uploading files instead."
		actionHref="/templates/new"
		actionLabel="Publish manually instead"
	/>
{:else}
	<Card class="max-w-2xl p-5">
		<form class="flex flex-col gap-5" onsubmit={publish}>
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Template name</span>
				<Input
					name="name"
					bind:value={name}
					required
					autocomplete="off"
					placeholder="my-template"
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
				<Input name="description" bind:value={description} autocomplete="off" />
			</label>

			{#if starter}
				<div class="flex flex-col gap-1.5 text-sm">
					<span class="text-content-muted">Starter contents</span>
					<div class="border-line bg-canvas rounded-md border p-3">
						<div class="flex flex-wrap items-center justify-between gap-2">
							<span class="text-content text-sm font-medium">{starter.name}</span>
							<span class="font-code text-content-faint text-xs">{starter.path}</span>
						</div>
						<p class="text-content-muted mt-1 text-sm">{starter.description}</p>
						{#if starter.tags.length > 0}
							<div class="mt-2 flex gap-1.5">
								{#each starter.tags as tag (tag)}
									<span
										class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs"
									>
										{tag}
									</span>
								{/each}
							</div>
						{/if}
					</div>
					<span class="text-content-faint text-xs">
						The shipped starter files are published directly; no upload is needed.
					</span>
				</div>
			{:else}
				<label class="flex flex-col gap-1.5 text-sm" for="template-file-upload">
					<span class="text-content-muted">Template files</span>
					<input
						id="template-file-upload"
						data-testid="file-upload"
						type="file"
						multiple
						required
						class="border-line bg-surface file:bg-action-subtle file:text-content block w-full rounded-md border px-3 py-2 text-sm file:mr-3 file:rounded-md file:border-0 file:px-3 file:py-1.5 focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none"
						onchange={(event) => {
							files = Array.from(event.currentTarget.files ?? []);
						}}
					/>
					<span class="text-content-faint text-xs">
						Include the root libredev.yaml manifest. Links and special files are rejected.
					</span>
				</label>

				{#if files.length > 0}
					<div>
						<h2 class="text-content text-sm font-medium">Selected files</h2>
						<ul class="text-content-muted mt-2 space-y-1 text-sm">
							{#each selectedNames as entry, index (index)}
								<li class="font-code text-xs">{entry}</li>
							{/each}
						</ul>
					</div>
				{/if}
			{/if}

			<ProvisionerTagsEditor
				disabled={stage === 'working'}
				busy={stage === 'working'}
				error={tagError}
				onchange={(tags, problems) => {
					provisionerTags = tags;
					tagProblems = problems;
				}}
			/>

			{#if failure}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">{failure}</p>
			{:else if status}
				<p class="text-content-muted text-sm" role="status">{status}</p>
			{/if}

			<div class="border-line flex items-center gap-3 border-t pt-5">
				<Button type="submit" disabled={!canPublish}>
					{stage === 'working'
						? 'Publishing…'
						: starter
							? 'Publish starter and create workspace'
							: 'Publish template'}
				</Button>
				{#if stage !== 'working'}
					<a class="text-action text-sm hover:underline" href={resolve('/(app)/templates')}>
						Cancel
					</a>
				{/if}
			</div>
		</form>
	</Card>
{/if}
