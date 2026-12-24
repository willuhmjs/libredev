<script lang="ts">
	import { page } from '$app/stores';
	import type { User } from '$lib/api/types.gen';
	import EmptyState from '$lib/components/empty-state.svelte';
	import SharingPanel from '$lib/components/sharing-panel.svelte';
	import { useTemplateIdentity } from '$lib/template-identity.svelte';
	import { reactiveQuery } from '$lib/query.svelte';

	const identity = useTemplateIdentity($page.data.me as User | null | undefined);
	const name = $derived(identity.name);
	// Strict organization-scoped resolution: the sharing panel is bound to
	// the RESOLVED row's id, so permission writes can never hit a
	// same-named template in another organization.
	const template = reactiveQuery(() => identity.byName());
</script>

<h2 class="text-content text-base font-semibold">Permissions</h2>
<p class="text-content-muted mt-1 text-sm">User and group access for {name}.</p>

{#if template.data}
	{#if template.isError}
		<p class="mt-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {template.error?.message ?? 'Could not refresh the template.'}
		</p>
	{/if}
	<SharingPanel
		resource="template"
		id={template.data.id}
		organizationId={template.data.organization_id}
		resourceName={template.data.display_name || template.data.name}
		noun="template"
	/>
{:else if identity.resolving}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading permissions…</p>
{:else if identity.missing}
	<div class="mt-5">
		<EmptyState
			title="No organization selected"
			description="This template address needs an organization to resolve. Pick one in the organization switcher, or open the template from the templates list."
		/>
	</div>
{:else if template.isPending}
	<p class="text-content-muted mt-5 text-sm" role="status">Loading permissions…</p>
{:else if template.isError}
	<div class="mt-5">
		<EmptyState
			title="Permissions unavailable"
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
