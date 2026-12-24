<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { useQueryClient } from '@tanstack/svelte-query';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import type { User } from '$lib/api/types.gen';
	import {
		templateKeys,
		templateVersionSourceQueryOptions,
		templateVersionsQueryOptions,
	} from '$lib/api/queries/templates';
	import { publishTemplateVersion, uploadTemplateArchive } from '$lib/api/templates';
	import EmptyState from '$lib/components/empty-state.svelte';
	import TemplateVersionCompare from '$lib/components/template-version-compare.svelte';
	import Button from '$lib/components/ui/button.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { useTemplateIdentity } from '$lib/template-identity.svelte';
	import { templateVersionPredecessors } from '$lib/template-version-compare';
	import { buildTar, normalizeArchiveEntryPath } from '$lib/templates-archive';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];
	interface EditableFile {
		path: string;
		content: string;
	}

	const identity = useTemplateIdentity($page.data.me as User | null | undefined);
	const name = $derived(identity.name);
	const versionParam = $derived($page.params.num ?? '');
	// Publishing imports a new version of the RESOLVED row; strict
	// organization-scoped resolution keeps that write on the intended
	// template, never a same-named template in another organization.
	const template = reactiveQuery(() => identity.byName());
	const versions = reactiveQuery(() => templateVersionsQueryOptions(template.data?.id));
	const version = $derived(
		(versions.data ?? []).find((item) => item.name === versionParam || item.id === versionParam)
	);
	const source = reactiveQuery(() =>
		templateVersionSourceQueryOptions(template.data?.id, version?.id)
	);
	const queryClient = useQueryClient();
	const comparisonPredecessors = $derived(
		version ? templateVersionPredecessors(versions.data ?? [], version) : []
	);
	let selectedComparisonId = $state('');
	const selectedComparison = $derived(
		comparisonPredecessors.find((item) => item.id === selectedComparisonId) ??
			comparisonPredecessors.at(-1)
	);
	const previousSource = reactiveQuery(() =>
		templateVersionSourceQueryOptions(template.data?.id, selectedComparison?.id)
	);
	const comparisonPending = $derived(
		Boolean(selectedComparison) &&
			(previousSource.isPending ||
				source.isPending ||
				Boolean(selectedComparison && previousSource.data?.version_id !== selectedComparison.id) ||
				Boolean(version && source.data?.version_id !== version.id))
	);
	const comparisonError = $derived(previousSource.error ?? source.error);

	let files = $state<EditableFile[]>([]);
	let loadedVersionId = $state('');
	let selectedPath = $state('');
	let newPath = $state('');
	let versionName = $state('');
	let message = $state('');
	let stage = $state<'idle' | 'working'>('idle');
	let status = $state('');
	let failure = $state<string | null>(null);
	let published = $state<{ id: string; name: string } | null>(null);

	const selectedFile = $derived(files.find((file) => file.path === selectedPath));

	$effect(() => {
		const data = source.data;
		if (data && loadedVersionId !== data.version_id) {
			files = data.files.map((file) => ({ path: file.path, content: file.content }));
			selectedPath = files[0]?.path ?? '';
			loadedVersionId = data.version_id;
			failure = null;
		}
	});

	function describeError(error: unknown): string {
		if (error instanceof ApiError) {
			const field = error.validations?.[0];
			return field ? `${field.field}: ${field.detail}` : (error.detail ?? error.message);
		}
		return error instanceof Error ? error.message : 'Could not publish the template source.';
	}

	function addFile(event: FormSubmitEvent) {
		event.preventDefault();
		failure = null;
		try {
			const path = normalizeArchiveEntryPath(newPath.trim());
			if (files.some((file) => file.path === path)) {
				throw new Error(`A file named ${path} already exists.`);
			}
			files = [...files, { path, content: '' }];
			selectedPath = path;
			newPath = '';
		} catch (error) {
			failure = describeError(error);
		}
	}

	function removeFile(path: string) {
		if (stage === 'working') return;
		const remaining = files.filter((file) => file.path !== path);
		files = remaining;
		if (selectedPath === path) selectedPath = remaining[0]?.path ?? '';
	}

	function updateSelected(content: string) {
		const selected = files.find((file) => file.path === selectedPath);
		if (selected) selected.content = content;
	}

	async function publish(event: Event) {
		event.preventDefault();
		const currentTemplate = template.data;
		const currentVersion = version;
		if (!currentTemplate || !currentVersion || !files.length || stage === 'working') return;
		stage = 'working';
		failure = null;
		published = null;
		try {
			status = 'Building the template archive…';
			const encoder = new TextEncoder();
			const archive = buildTar(
				files.map((file) => ({
					path: normalizeArchiveEntryPath(file.path),
					data: encoder.encode(file.content),
				}))
			);
			status = 'Uploading the archive…';
			const uploaded = await uploadTemplateArchive(archive);
			const result = await publishTemplateVersion(
				currentTemplate.id,
				{
					file_id: uploaded.id,
					...(versionName.trim() ? { name: versionName.trim() } : {}),
					message:
						message.trim() || `Edit ${currentVersion.name || currentVersion.id} from the web UI`,
					// Explicit classic values follow the source into the new import;
					// rich/build parameters remain their own separate input models.
					inherit_variables_from_version_id: currentVersion.id,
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

{#if template.data && version}
	<div class="mb-5 flex flex-wrap items-start justify-between gap-4">
		<div>
			<h2 class="text-content text-base font-semibold">
				Edit source: {version.name || version.id}
			</h2>
			<p class="text-content-muted mt-1 text-sm">
				Edit, add, or remove text files, then import and activate a new immutable version.
			</p>
		</div>
		<a
			class="text-action text-sm hover:underline"
			href={identity.withIdentity(
				resolve('/(app)/templates/[name]/versions/[num]', {
					name,
					num: version.name || version.id,
				})
			)}
		>
			Back to version
		</a>
	</div>
	<p class="text-content-faint mb-5 max-w-3xl text-xs">
		Explicit classic variable values are inherited from this version. Rich parameter schemas are
		discovered from the edited source during import; workspace build parameters are not edited here.
		Only users with template manage permission can read or publish source.
	</p>

	{#if source.isPending}
		<p class="text-content-muted text-sm" role="status">Loading template source…</p>
	{:else if source.isError}
		<EmptyState
			title="Source unavailable"
			description={`${source.error?.message ?? 'Could not load this version’s source.'} You need permission to manage this template to edit source.`}
		/>
	{:else if source.data}
		<div class="flex flex-col gap-5">
			<div class="grid min-w-0 gap-4 lg:grid-cols-[16rem_minmax(0,1fr)]">
				<aside class="border-line bg-surface rounded-lg border p-3">
					<div class="mb-2 flex items-center justify-between gap-2">
						<h3 class="text-content text-sm font-medium">Files</h3>
						<span class="text-content-faint text-xs">{files.length}</span>
					</div>
					{#if files.length}
						<ul class="space-y-1">
							{#each files as file (file.path)}
								<li class="flex items-center gap-1">
									<button
										type="button"
										class={selectedPath === file.path
											? 'bg-action-subtle text-content min-w-0 flex-1 rounded px-2 py-1.5 text-left'
											: 'text-content-muted hover:bg-canvas min-w-0 flex-1 rounded px-2 py-1.5 text-left'}
										onclick={() => (selectedPath = file.path)}
										disabled={stage === 'working'}
									>
										<span class="font-code block truncate text-xs" title={file.path}>
											{file.path}
										</span>
									</button>
									<button
										type="button"
										class="text-content-faint rounded px-1.5 py-1 text-xs hover:text-[var(--ld-danger)]"
										aria-label={`Remove ${file.path}`}
										onclick={() => removeFile(file.path)}
										disabled={stage === 'working'}
									>
										Remove
									</button>
								</li>
							{/each}
						</ul>
					{:else}
						<p class="text-content-muted py-3 text-sm">No retained source files.</p>
					{/if}
					<form class="border-line mt-3 border-t pt-3" onsubmit={addFile}>
						<label class="text-content-muted mb-1.5 block text-xs" for="new-source-path">
							Add a file
						</label>
						<Input
							id="new-source-path"
							bind:value={newPath}
							placeholder="modules/net/main.tf"
							required
							disabled={stage === 'working'}
							autocomplete="off"
						/>
						<Button
							type="submit"
							variant="outline"
							size="sm"
							class="mt-2 w-full"
							disabled={stage === 'working' || !newPath.trim()}
						>
							Add file
						</Button>
						<p class="text-content-faint mt-2 text-xs">
							Allowed extensions include .tf, .tfvars, .json, .yaml, .yml, .tpl, .md, and .sh. Paths
							must stay inside the template root.
						</p>
					</form>
				</aside>

				<section class="border-line bg-surface min-w-0 rounded-lg border p-4">
					{#if selectedFile}
						<div class="mb-3 flex items-center justify-between gap-3">
							<h3 class="font-code text-content min-w-0 truncate text-sm" title={selectedFile.path}>
								{selectedFile.path}
							</h3>
							<span class="text-content-faint shrink-0 text-xs">
								{selectedFile.content.length} characters
							</span>
						</div>
						<label class="sr-only" for="source-content">Contents of {selectedFile.path}</label>
						<textarea
							id="source-content"
							class="border-line bg-canvas text-content font-code min-h-[28rem] w-full resize-y rounded-md border p-3 text-sm leading-6 focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none disabled:opacity-50"
							value={selectedFile.content}
							oninput={(event) => updateSelected(event.currentTarget.value)}
							disabled={stage === 'working'}
							spellcheck="false"></textarea>
					{:else}
						<EmptyState
							title="No file selected"
							description="Add a source file using the file panel, then edit its contents here."
						/>
					{/if}
				</section>
			</div>

			<TemplateVersionCompare
				currentVersion={version}
				predecessors={comparisonPredecessors}
				selectedVersion={selectedComparison}
				onSelect={(versionId) => {
					selectedComparisonId = versionId;
				}}
				previousSource={previousSource.data}
				currentSource={source.data}
				pending={comparisonPending}
				error={comparisonError}
			/>

			<section class="border-line rounded-lg border p-4">
				<h3 class="text-content text-sm font-medium">Publish as a new version</h3>
				<p class="text-content-muted mt-1 text-sm">
					The current version is not modified. Activation happens only after the new import
					succeeds.
				</p>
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
							placeholder="Describe these source changes"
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
					Source published and version activated.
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
					</a>
					or
					<a
						class="text-action hover:underline"
						href={identity.withIdentity(
							resolve('/(app)/templates/[name]/versions/[num]/edit', {
								name,
								num: published.name,
							})
						)}
					>
						continue editing
					</a>.
				</p>
			{/if}

			<div class="border-line flex items-center gap-3 border-t pt-5">
				<Button
					type="button"
					onclick={publish}
					loading={stage === 'working'}
					disabled={!files.length || stage === 'working'}
				>
					{stage === 'working' ? 'Publishing…' : 'Publish new version'}
				</Button>
				<a
					class="text-action text-sm hover:underline"
					href={identity.withIdentity(
						resolve('/(app)/templates/[name]/versions/[num]', {
							name,
							num: version.name || version.id,
						})
					)}
				>
					Cancel
				</a>
			</div>
		</div>
	{/if}
{:else if identity.resolving}
	<p class="text-content-muted text-sm" role="status">Loading template version…</p>
{:else if identity.missing}
	<EmptyState
		title="No organization selected"
		description="This template address needs an organization to resolve. Pick one in the organization switcher, or open the template from the templates list."
	/>
{:else if template.isPending || versions.isPending}
	<p class="text-content-muted text-sm" role="status">Loading template version…</p>
{:else if template.isError}
	<EmptyState
		title="Template unavailable"
		description={template.error?.message ?? 'Could not load this template.'}
	/>
{:else if versions.isError}
	<EmptyState
		title="Versions unavailable"
		description={versions.error?.message ?? 'Could not load template versions.'}
	/>
{:else}
	<EmptyState
		title="Version not found"
		description="No version of this template matched the requested name or id."
	/>
{/if}
