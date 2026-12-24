<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { useQueryClient } from '@tanstack/svelte-query';
	import { templateKeys, templateVersionsQueryOptions } from '$lib/api/queries/templates';
	import type { User } from '$lib/api/types.gen';
	import { cleanupTemplateVersions } from '$lib/api/templates';
	import EmptyState from '$lib/components/empty-state.svelte';
	import TemplateCleanupPanel from '$lib/components/template-cleanup-panel.svelte';
	import { useTemplateIdentity } from '$lib/template-identity.svelte';
	import { reactiveQuery } from '$lib/query.svelte';

	const identity = useTemplateIdentity($page.data.me as User | null | undefined);
	const name = $derived(identity.name);
	// The resolved row is the only cleanup/cleanup-panel subject: every
	// version link re-carries the identity so a click cannot retarget.
	const template = reactiveQuery(() => identity.byName());
	const versions = reactiveQuery(() => templateVersionsQueryOptions(template.data?.id));
	const versionList = $derived(versions.data ?? []);
	const templateId = $derived(template.data?.id);
	const queryClient = useQueryClient();
</script>

<h2 class="text-content text-base font-semibold">Versions</h2>
<p class="text-content-muted mt-1 text-sm">Published template versions and their import status.</p>

{#if template.data}
	{#if versionList.length > 0}
		{#if versions.isError}
			<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
				Refresh failed: {versions.error?.message ?? 'Could not refresh versions.'}
			</p>
		{/if}
		<ul class="divide-line border-line bg-surface mt-5 divide-y rounded-lg border">
			{#each versionList as version (version.id)}
				<li class="flex flex-wrap items-center justify-between gap-3 p-4 text-sm">
					<div class="flex items-center gap-3">
						<a
							class="text-action font-medium hover:underline"
							href={identity.withIdentity(
								resolve('/(app)/templates/[name]/versions/[num]', {
									name,
									num: version.name || version.id,
								})
							)}
						>
							{version.name || version.id}
						</a>
						<a
							class="text-action text-xs hover:underline"
							href={identity.withIdentity(
								resolve('/(app)/templates/[name]/versions/[num]/edit', {
									name,
									num: version.name || version.id,
								})
							)}
						>
							Edit source
						</a>
					</div>
					<span class="flex items-center gap-2">
						{#if version.id === template.data.active_version_id}
							<span class="ld-status--succeeded text-xs">active</span>
						{/if}
						{#if version.archived}
							<span class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs">
								archived
							</span>
						{/if}
						{#if version.workspace_count > 0}
							<span
								class="text-content-faint text-xs"
								title="Live workspaces whose newest build pins this version"
							>
								{version.workspace_count}
								workspace{version.workspace_count === 1 ? '' : 's'}
							</span>
						{/if}
						<span class="ld-status--{version.job_status}">{version.job_status}</span>
					</span>
					<time class="font-code text-content-faint text-xs" datetime={version.created_at}>
						{version.created_at}
					</time>
				</li>
			{/each}
		</ul>
	{:else if versions.isPending}
		<p class="text-content-muted mt-5 text-sm" role="status">Loading versions…</p>
	{:else if versions.isError}
		<div class="mt-5">
			<EmptyState
				title="Versions unavailable"
				description={versions.error?.message ?? 'Could not load template versions.'}
			/>
		</div>
	{:else}
		<div class="mt-5">
			<EmptyState title="No versions" description="This template has no published versions." />
		</div>
	{/if}
	{#if versionList.length > 0 && templateId}
		<TemplateCleanupPanel
			template={template.data}
			versions={versionList}
			runCleanup={(mode) =>
				cleanupTemplateVersions(templateId, { failedOnly: mode === 'failed-only' })}
			onChanged={() => void queryClient.invalidateQueries({ queryKey: templateKeys.all })}
		/>
	{/if}
{:else if identity.resolving}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading template…</p>
{:else if identity.missing}
	<EmptyState
		title="No organization selected"
		description="This template address needs an organization to resolve. Pick one in the organization switcher, or open the template from the templates list."
	/>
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
