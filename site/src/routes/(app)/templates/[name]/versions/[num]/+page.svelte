<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import {
		setTemplateVersionArchivedMutationOptions,
		templateKeys,
		templateVersionResourcesQueryOptions,
		templateVersionSourceQueryOptions,
		templateVersionsQueryOptions,
	} from '$lib/api/queries/templates';
	import {
		cancelTemplateDryRun,
		cancelTemplateVersion,
		createTemplateDryRun,
		getTemplateDryRunMatchedProvisioners,
		streamTemplateDryRunLogs,
		streamTemplateVersionLogs,
		type DryRunMatchedProvisioners,
		type TemplateDryRunJob,
	} from '$lib/api/templates';
	import { ApiError } from '$lib/api/client';
	import type { User } from '$lib/api/types.gen';
	import type { TemplateVersionRecord } from '$lib/api/templates';
	import type { JobLog } from '$lib/api/builds';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Dialog from '$lib/components/ui/dialog.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import ProvisionerTagsEditor from '$lib/components/provisioner-tags-editor.svelte';
	import TemplateVersionCompare from '$lib/components/template-version-compare.svelte';
	import TemplateVersionResources from '$lib/components/template-version-resources.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { useTemplateIdentity } from '$lib/template-identity.svelte';
	import { templateVersionPredecessors } from '$lib/template-version-compare';
	import { templateDeleteConfirmationMatches } from '$lib/template-settings';

	const queryClient = useQueryClient();
	const identity = useTemplateIdentity($page.data.me as User | null | undefined);
	const name = $derived(identity.name);
	const versionParam = $derived($page.params.num ?? '');
	// Strict organization-scoped lookup; the archive mutation below targets
	// this row's id, and both back links re-carry the identity.
	const template = reactiveQuery(() => identity.byName());
	const versions = reactiveQuery(() => templateVersionsQueryOptions(template.data?.id));
	const versionList = $derived(versions.data ?? []);
	const version = $derived(
		versionList.find((item) => item.name === versionParam || item.id === versionParam)
	);
	const versionId = $derived(version?.id);
	let activeTab = $state<'details' | 'resources' | 'compare'>('details');
	const resources = reactiveQuery(() =>
		templateVersionResourcesQueryOptions(versionId, activeTab === 'resources')
	);
	const comparisonPredecessors = $derived(
		version ? templateVersionPredecessors(versionList, version) : []
	);
	let selectedComparisonId = $state('');
	const selectedComparison = $derived(
		comparisonPredecessors.find((item) => item.id === selectedComparisonId) ??
			comparisonPredecessors.at(-1)
	);
	const comparisonEnabled = $derived(
		activeTab === 'compare' && Boolean(version && selectedComparison)
	);
	const previousSource = reactiveQuery(() =>
		templateVersionSourceQueryOptions(template.data?.id, selectedComparison?.id, comparisonEnabled)
	);
	const comparisonCurrentSource = reactiveQuery(() =>
		templateVersionSourceQueryOptions(template.data?.id, versionId, comparisonEnabled)
	);
	const comparisonPending = $derived(
		comparisonEnabled &&
			(previousSource.isPending ||
				comparisonCurrentSource.isPending ||
				Boolean(selectedComparison && previousSource.data?.version_id !== selectedComparison.id) ||
				Boolean(version && comparisonCurrentSource.data?.version_id !== version.id))
	);
	const comparisonError = $derived(previousSource.error ?? comparisonCurrentSource.error);

	let importLogs = $state<JobLog[]>([]);
	let importStream = $state<'idle' | 'streaming' | 'done' | 'error'>('idle');
	let importError = $state<string | null>(null);
	let importTerminal = $state<string | null>(null);
	let lastImportLogId = 0;
	let cancelingImport = $state(false);

	$effect(() => {
		const id = versionId;
		activeTab = 'details';
		selectedComparisonId = '';
		importLogs = [];
		lastImportLogId = 0;
		importStream = 'idle';
		importError = null;
		importTerminal = null;
		if (!id) return;
		importStream = 'streaming';
		const handle = streamTemplateVersionLogs(
			id,
			{
				onLog(log) {
					if (log.id <= lastImportLogId) return;
					lastImportLogId = log.id;
					importLogs.push(log);
					importError = null;
				},
				onTerminal(status) {
					importTerminal = status;
					importStream = 'done';
					void queryClient.invalidateQueries({ queryKey: templateKeys.all });
				},
				onReconnect(_error, cursor) {
					importError = `Connection interrupted; resuming after log ${cursor}…`;
				},
				onError(error) {
					importError = error instanceof Error ? error.message : 'Import log stream failed.';
					importStream = 'error';
				},
			},
			{ reconnect: true, after: lastImportLogId }
		);
		return () => handle.close();
	});

	async function cancelImport(id: string) {
		cancelingImport = true;
		importError = null;
		try {
			await cancelTemplateVersion(id);
			await queryClient.invalidateQueries({ queryKey: templateKeys.all });
		} catch (error) {
			importError = error instanceof Error ? error.message : 'Could not cancel this import.';
		} finally {
			cancelingImport = false;
		}
	}

	// Archiving is reversible only via unarchive and blocked server-side for
	// the active version, so the UI demands the exact version name before
	// archiving and never asks when restoring.
	const archiveVersion = createMutation(() =>
		setTemplateVersionArchivedMutationOptions(template.data?.id)
	);
	let archiveOpen = $state(false);
	let archiveName = $state('');
	const archiveTarget = $derived(
		version && !version.archived && version.id !== template.data?.active_version_id ? version : null
	);
	const archiveConfirmed = $derived(
		templateDeleteConfirmationMatches(archiveName, archiveTarget?.name || archiveTarget?.id)
	);
	const archiveError = $derived(
		archiveVersion.error instanceof Error
			? archiveVersion.error.message
			: archiveVersion.error
				? String(archiveVersion.error)
				: null
	);

	function openArchiveDialog() {
		archiveName = '';
		archiveOpen = true;
	}

	async function confirmArchive() {
		if (!archiveTarget || !archiveConfirmed) return;
		try {
			await archiveVersion.mutateAsync({ versionId: archiveTarget.id, archived: true });
			archiveOpen = false;
			await queryClient.invalidateQueries({ queryKey: templateKeys.all });
		} catch {
			// Surfaced inline through `archiveError`; the dialog stays open.
		}
	}

	async function unarchiveVersion(target: TemplateVersionRecord) {
		try {
			await archiveVersion.mutateAsync({ versionId: target.id, archived: false });
			await queryClient.invalidateQueries({ queryKey: templateKeys.all });
		} catch {
			// Surfaced inline below the header buttons via `archiveError`.
		}
	}

	let workspaceName = $state('dry-run');
	let dryRunBusy = $state(false);
	let dryRunError = $state<string | null>(null);
	let dryJob = $state<TemplateDryRunJob | null>(null);
	let dryLogs = $state<JobLog[]>([]);
	let dryStream = $state<'idle' | 'streaming' | 'done' | 'error'>('idle');
	let lastDryLogId = 0;
	// Exact wire value from the tag editor: `undefined` omits the field so
	// the server inherits the import tags; a map (including `{}`) overrides.
	let dryTags = $state<Record<string, string> | undefined>(undefined);
	let dryTagProblems = $state<string[]>([]);
	let dryTagError = $state<string | null>(null);
	let matched = $state<DryRunMatchedProvisioners | null>(null);
	let matchedState = $state<'idle' | 'loading' | 'ready' | 'error'>('idle');
	let matchedError = $state<string | null>(null);
	const dryVersionId = $derived(dryJob?.template_version_id);
	const dryJobId = $derived(dryJob?.id);

	// Aggregate matched-daemon diagnostics for the created job's persisted
	// (server-pinned) tags. One fetch per job id; log-stream and cancel
	// status updates reuse it without refetching.
	$effect(() => {
		const versionId = dryVersionId;
		const jobId = dryJobId;
		matched = null;
		matchedError = null;
		if (!versionId || !jobId) {
			matchedState = 'idle';
			return;
		}
		matchedState = 'loading';
		getTemplateDryRunMatchedProvisioners(versionId, jobId)
			.then((result) => {
				if (dryJob?.id !== jobId) return;
				matched = result;
				matchedState = 'ready';
			})
			.catch((error: unknown) => {
				if (dryJob?.id !== jobId) return;
				matchedError =
					error instanceof Error ? error.message : 'Could not check matched provisioners.';
				matchedState = 'error';
			});
	});

	$effect(() => {
		const versionId = dryVersionId;
		const jobId = dryJobId;
		dryLogs = [];
		lastDryLogId = 0;
		dryStream = 'idle';
		if (!versionId || !jobId) return;
		dryStream = 'streaming';
		const handle = streamTemplateDryRunLogs(
			versionId,
			jobId,
			{
				onLog(log) {
					if (log.id <= lastDryLogId) return;
					lastDryLogId = log.id;
					dryLogs.push(log);
					dryRunError = null;
				},
				onTerminal(status) {
					dryStream = 'done';
					if (dryJob) dryJob = { ...dryJob, status };
				},
				onReconnect(_error, cursor) {
					dryRunError = `Connection interrupted; resuming after log ${cursor}…`;
				},
				onError(error) {
					dryRunError = error instanceof Error ? error.message : 'Dry-run log stream failed.';
					dryStream = 'error';
				},
			},
			{ reconnect: true, after: lastDryLogId }
		);
		return () => handle.close();
	});

	async function startDryRun(id: string) {
		if (dryTagProblems.length > 0) return;
		dryRunBusy = true;
		dryRunError = null;
		dryTagError = null;
		try {
			dryJob = await createTemplateDryRun(id, {
				workspace_name: workspaceName,
				...(dryTags ? { provisioner_tags: dryTags } : {}),
			});
		} catch (error) {
			// A reserved-key refusal from the tag intake belongs in the
			// editor; anything else stays in the generic banner.
			const refusal =
				error instanceof ApiError
					? error.validations?.find((problem) => problem.field.startsWith('provisioner_tags'))
					: undefined;
			if (refusal) {
				dryTagError = `${refusal.field}: ${refusal.detail}`;
			} else {
				dryRunError = error instanceof Error ? error.message : 'Could not start the dry run.';
			}
		} finally {
			dryRunBusy = false;
		}
	}

	async function cancelDryRun() {
		if (!dryJob) return;
		dryRunBusy = true;
		dryRunError = null;
		try {
			dryJob = await cancelTemplateDryRun(dryJob.template_version_id, dryJob.id);
		} catch (error) {
			dryRunError = error instanceof Error ? error.message : 'Could not cancel the dry run.';
		} finally {
			dryRunBusy = false;
		}
	}
</script>

{#if template.data}
	{#if version}
		<div class="mb-5 flex items-center justify-between gap-4">
			<div>
				<h2 class="text-content text-base font-semibold">{version.name || version.id}</h2>
				<p class="text-content-muted text-sm">Template version details</p>
			</div>
			<div class="flex flex-wrap items-center gap-4">
				{#if version.job_status === 'pending' || version.job_status === 'running'}
					<Button
						variant="destructive"
						size="sm"
						loading={cancelingImport}
						onclick={() => void cancelImport(version.id)}
					>
						Cancel import
					</Button>
				{/if}
				{#if version.archived}
					<Button
						size="sm"
						loading={archiveVersion.isPending}
						onclick={() => void unarchiveVersion(version)}
					>
						Unarchive
					</Button>
				{:else if archiveTarget}
					<Button
						variant="outline"
						size="sm"
						disabled={archiveVersion.isPending}
						onclick={openArchiveDialog}
					>
						Archive
					</Button>
				{/if}
				<a
					class="text-action text-sm font-medium hover:underline"
					href={identity.withIdentity(
						resolve('/(app)/templates/[name]/versions/[num]/edit', {
							name,
							num: version.name || version.id,
						})
					)}
				>
					Edit source
				</a>
				<a
					class="text-action text-sm hover:underline"
					href={identity.withIdentity(resolve('/(app)/templates/[name]/versions', { name }))}
				>
					All versions
				</a>
			</div>
		</div>
		{#if versions.isError}
			<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
				Refresh failed: {versions.error?.message ?? 'Could not refresh this version.'}
			</p>
		{/if}
		{#if archiveError}
			<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
				Archive change failed: {archiveError}
			</p>
		{/if}
		<div
			class="border-line mb-5 flex gap-1 border-b"
			role="tablist"
			aria-label="Template version sections"
		>
			<button
				type="button"
				role="tab"
				aria-selected={activeTab === 'details'}
				class="px-3 py-2 text-sm {activeTab === 'details'
					? 'text-action border-action border-b-2 font-medium'
					: 'text-content-muted'}"
				onclick={() => (activeTab = 'details')}
			>
				Details
			</button>
			<button
				type="button"
				role="tab"
				aria-selected={activeTab === 'resources'}
				class="px-3 py-2 text-sm {activeTab === 'resources'
					? 'text-action border-action border-b-2 font-medium'
					: 'text-content-muted'}"
				onclick={() => (activeTab = 'resources')}
			>
				Resources
			</button>
			<button
				id="template-version-compare-tab"
				type="button"
				role="tab"
				aria-selected={activeTab === 'compare'}
				aria-controls="template-version-compare-panel"
				class="px-3 py-2 text-sm {activeTab === 'compare'
					? 'text-action border-action border-b-2 font-medium'
					: 'text-content-muted'}"
				onclick={() => (activeTab = 'compare')}
			>
				Compare source
			</button>
		</div>
		{#if activeTab === 'resources'}
			<TemplateVersionResources
				resources={resources.data}
				pending={resources.isPending}
				error={resources.error}
			/>
		{/if}
		{#if activeTab === 'compare'}
			<div
				id="template-version-compare-panel"
				role="tabpanel"
				aria-labelledby="template-version-compare-tab"
			>
				<TemplateVersionCompare
					currentVersion={version}
					predecessors={comparisonPredecessors}
					selectedVersion={selectedComparison}
					onSelect={(versionId) => {
						selectedComparisonId = versionId;
					}}
					previousSource={previousSource.data}
					currentSource={comparisonCurrentSource.data}
					pending={comparisonPending}
					error={comparisonError}
				/>
			</div>
		{/if}
		<Card class="p-5" hidden={activeTab !== 'details'}>
			<dl class="space-y-3 text-sm">
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Version</dt>
					<dd class="font-code text-xs">{version.name || version.id}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Status</dt>
					<dd class="ld-status--{version.job_status}">{version.job_status}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Active</dt>
					<dd>{version.id === template.data.active_version_id ? 'Yes' : 'No'}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Archived</dt>
					<dd>{version.archived ? 'Yes' : 'No'}</dd>
				</div>
				{#if version.workspace_count > 0}
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">Used by</dt>
						<dd title="Live workspaces whose newest build pins this version">
							{version.workspace_count}
							workspace{version.workspace_count === 1 ? '' : 's'}
						</dd>
					</div>
				{/if}
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Created</dt>
					<dd>{version.created_at}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Message</dt>
					<dd>{version.message || 'No message provided.'}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Version id</dt>
					<dd class="font-code max-w-64 truncate text-xs">{version.id}</dd>
				</div>
			</dl>
		</Card>
		{#if version.job_status === 'failed' || version.job_status === 'canceled'}
			<p class="text-content-muted mt-4 text-sm" role="status" hidden={activeTab !== 'details'}>
				This attempt is not activatable. Edit the source and publish again with the same version
				name; the failed attempt will be archived and its logs retained.
			</p>
		{/if}
		<Card class="mt-5 p-5" hidden={activeTab !== 'details'}>
			<div class="flex items-center justify-between gap-3">
				<h2 class="text-content text-sm font-semibold">Import logs</h2>
				<span class="text-content-faint text-xs" role="status">
					{importStream === 'done'
						? `stream complete (${importTerminal ?? 'unknown'})`
						: importStream}
				</span>
			</div>
			{#if importError}
				<p class="text-content-muted mt-2 text-sm" role="alert">{importError}</p>
			{/if}
			{#if importLogs.length === 0}
				<p class="text-content-muted mt-3 text-sm">
					{importStream === 'streaming'
						? 'Waiting for provisioner output…'
						: 'No import log lines.'}
				</p>
			{:else}
				<pre
					class="font-code border-line bg-canvas mt-3 max-h-96 overflow-auto rounded-md border p-3 text-xs leading-5 whitespace-pre-wrap">{#each importLogs as log (log.id)}<span
							>{log.output}</span
						>{/each}</pre>
			{/if}
		</Card>

		{#if activeTab === 'details' && version.job_status === 'succeeded'}
			<Card class="mt-5 p-5">
				<h2 class="text-content text-sm font-semibold">Template dry run</h2>
				<p class="text-content-muted mt-1 text-sm">
					Plan and inspect this version without creating a workspace or applying resources.
				</p>
				<form
					class="mt-4 flex flex-wrap items-end gap-3"
					onsubmit={(event) => {
						event.preventDefault();
						void startDryRun(version.id);
					}}
				>
					<label class="text-content-muted text-sm">
						<span class="mb-1 block">Workspace name</span>
						<Input bind:value={workspaceName} required pattern="[a-z][a-z0-9-]*" />
					</label>
					<Button
						type="submit"
						loading={dryRunBusy && !dryJob}
						disabled={dryTagProblems.length > 0}
					>
						Start dry run
					</Button>
				</form>
				<div class="mt-4">
					<ProvisionerTagsEditor
						disabled={dryRunBusy}
						busy={dryRunBusy}
						error={dryTagError}
						inheritedSummary="Leaving this unset runs the dry run on the same daemons that imported this version."
						onchange={(tags, problems) => {
							dryTags = tags;
							dryTagProblems = problems;
						}}
					/>
				</div>
				{#if dryRunError}
					<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{dryRunError}</p>
				{/if}
				{#if dryJob}
					<div class="mt-4 flex flex-wrap items-center justify-between gap-3">
						<p class="text-sm">
							Dry-run job <span class="ld-status--{dryJob.status}">{dryJob.status}</span>
						</p>
						{#if dryJob.status === 'pending' || dryJob.status === 'running'}
							<Button
								variant="destructive"
								size="sm"
								loading={dryRunBusy}
								onclick={() => void cancelDryRun()}
							>
								Cancel dry run
							</Button>
						{/if}
					</div>
					{#if dryJob.tags && Object.keys(dryJob.tags).length > 0}
						<p class="text-content-faint mt-2 text-xs" role="status">
							Claim tags:
							{#each Object.entries(dryJob.tags) as [tagKey, tagValue] (tagKey)}
								<span class="border-line font-code mr-1 rounded border px-1 py-0.5">
									{tagKey}={tagValue}
								</span>
							{/each}
						</p>
					{/if}
					<p
						class="text-content-muted mt-2 text-sm"
						role="status"
						aria-busy={matchedState === 'loading' || undefined}
						data-testid="dry-run-matched-provisioners"
					>
						{#if matchedState === 'loading'}
							Checking for provisioners that can claim this job…
						{:else if matchedState === 'error'}
							{matchedError}
						{:else if matched && matched.count > 0}
							{matched.count} provisioner{matched.count === 1 ? '' : 's'} can claim this job ({matched.available}
							online now).
						{:else if matched}
							No provisioner matches these claim tags; the job stays queued until a matching daemon
							registers.
						{:else}
							Matched-provisioner status is unavailable.
						{/if}
					</p>
					{#if dryJob.error}
						<pre
							class="mt-3 text-sm whitespace-pre-wrap text-[var(--ld-danger)]">{dryJob.error}</pre>
					{/if}
					<p class="text-content-faint mt-2 text-xs" role="status">log stream: {dryStream}</p>
					{#if dryLogs.length > 0}
						<pre
							class="font-code border-line bg-canvas mt-3 max-h-96 overflow-auto rounded-md border p-3 text-xs leading-5 whitespace-pre-wrap">{#each dryLogs as log (log.id)}<span
									>{log.output}</span
								>{/each}</pre>
					{:else}
						<p class="text-content-muted mt-3 text-sm">Waiting for dry-run output…</p>
					{/if}
				{/if}
			</Card>
		{/if}
		{#if archiveTarget}
			<Dialog bind:open={archiveOpen} title={`Archive ${archiveTarget.name || archiveTarget.id}?`}>
				<p>
					Archiving keeps the version and its logs but removes it from the pool of versions new
					workspaces and builds can select. Live workspaces pinned to it keep running; unarchive
					restores it at any time.
				</p>
				<form
					class="mt-4"
					onsubmit={(event) => {
						event.preventDefault();
						void confirmArchive();
					}}
				>
					<label class="flex flex-col gap-1.5">
						<span class="text-content-muted">
							Type the version name <code>{archiveTarget.name || archiveTarget.id}</code>
							to confirm
						</span>
						<Input
							bind:value={archiveName}
							autocomplete="off"
							autocapitalize="none"
							spellcheck="false"
							placeholder={archiveTarget.name || archiveTarget.id}
							disabled={archiveVersion.isPending}
						/>
					</label>
					{#if archiveError}
						<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
							Archive failed: {archiveError}
						</p>
					{/if}
					<div class="mt-6 flex justify-end gap-2">
						<Button
							type="button"
							variant="outline"
							disabled={archiveVersion.isPending}
							onclick={() => (archiveOpen = false)}
						>
							Cancel
						</Button>
						<Button
							type="submit"
							variant="destructive"
							loading={archiveVersion.isPending}
							disabled={!archiveConfirmed}
						>
							Archive version
						</Button>
					</div>
				</form>
			</Dialog>
		{/if}
	{:else if versions.isPending}
		<p class="text-content-muted text-sm" role="status">Loading version…</p>
	{:else if versions.isError}
		<EmptyState
			title="Version unavailable"
			description={versions.error?.message ?? 'Could not load this version.'}
		/>
	{:else}
		<EmptyState
			title="Version not found"
			description="No published version of this template matched this name or id. The delivered versions list is complete, so a missing entry means the version does not exist here."
		/>
	{/if}
{:else if identity.resolving}
	<p class="text-content-muted text-sm" role="status">Loading template…</p>
{:else if identity.missing}
	<EmptyState
		title="No organization selected"
		description="This template address needs an organization to resolve. Pick one in the organization switcher, or open the template from the templates list."
	/>
{:else if template.isPending}
	<p class="text-content-muted text-sm" role="status">Loading template…</p>
{:else if template.isError}
	<EmptyState
		title="Template unavailable"
		description={template.error?.message ?? 'Could not load this template.'}
	/>
{:else}
	<EmptyState
		title="Template not found"
		description="No template with this name exists in the selected organization."
	/>
{/if}
