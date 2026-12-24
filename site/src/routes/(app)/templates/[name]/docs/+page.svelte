<script lang="ts">
	import { page } from '$app/stores';
	import { templateVersionsQueryOptions } from '$lib/api/queries/templates';
	import type { User } from '$lib/api/types.gen';
	import EmptyState from '$lib/components/empty-state.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { useTemplateIdentity } from '$lib/template-identity.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { findActiveTemplateVersion } from '$lib/template-docs';
	import TemplateDocsView from './template-docs-view.svelte';

	const identity = useTemplateIdentity($page.data.me as User | null | undefined);
	// Organization-scoped strict lookup: the README always comes from the
	// resolved row, never a same-named template in another organization.
	const template = reactiveQuery(() => identity.byName());
	const versions = reactiveQuery(() =>
		templateVersionsQueryOptions(template.data?.active_version_id ? template.data.id : undefined)
	);
	const activeVersion = $derived(
		findActiveTemplateVersion(template.data?.active_version_id, versions.data)
	);
</script>

{#if template.data}
	{#if !template.data.active_version_id}
		<EmptyState
			title="No documentation yet"
			description="Publish and activate a template version to see its README documentation."
		/>
	{:else}
		<QueryState
			pending={versions.isPending}
			error={versions.error}
			hasData={Boolean(versions.data)}
			loadingText="Loading documentation…"
			errorTitle="Documentation unavailable"
		>
			{#if activeVersion}
				<TemplateDocsView
					readme={activeVersion.readme}
					versionName={activeVersion.name || activeVersion.id}
				/>
			{:else}
				<EmptyState
					title="Documentation unavailable"
					description="The template's active version could not be found in the versions available to you."
				/>
			{/if}
		</QueryState>
	{/if}
{:else if identity.resolving}
	<p class="text-content-muted text-sm" role="status">Loading documentation…</p>
{:else if identity.missing}
	<EmptyState
		title="No organization selected"
		description="This template address needs an organization to resolve. Pick one in the organization switcher, or open the template from the templates list."
	/>
{:else if template.isPending}
	<p class="text-content-muted text-sm" role="status">Loading documentation…</p>
{:else if template.isError}
	<div role="alert">
		<EmptyState
			title="Documentation unavailable"
			description={template.error?.message ?? 'Could not load this template.'}
		/>
	</div>
{:else}
	<EmptyState
		title="Template not found"
		description="No template with this name exists in the selected organization."
	/>
{/if}
