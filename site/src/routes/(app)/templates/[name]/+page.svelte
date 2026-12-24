<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import { templateVersionsQueryOptions } from '$lib/api/queries/templates';
	import type { User } from '$lib/api/types.gen';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { useTemplateIdentity } from '$lib/template-identity.svelte';
	import { reactiveQuery } from '$lib/query.svelte';

	const identity = useTemplateIdentity($page.data.me as User | null | undefined);
	const name = $derived(identity.name);
	// Strict organization-scoped lookup; every downstream link re-carries
	// the identity so workspace creation targets the intended template row.
	const template = reactiveQuery(() => identity.byName());
	const versions = reactiveQuery(() => templateVersionsQueryOptions(template.data?.id));
	const items = $derived(versions.data ?? []);
	const activeVersion = $derived(
		items.find((version) => version.id === template.data?.active_version_id)
	);

	/** Navigate to an already-resolved path with the identity query appended. */
	function gotoIdentity(path: string): Promise<void> {
		// eslint-disable-next-line svelte/no-navigation-without-resolve -- resolved path with identity query appended
		return goto(identity.withIdentity(path));
	}
</script>

{#if identity.resolving}
	<p class="text-content-muted text-sm" role="status">Loading template…</p>
{:else if identity.missing}
	<EmptyState
		title="No organization selected"
		description="This template address needs an organization to resolve. Pick one in the organization switcher, or open the template from the templates list."
	>
		<a class="text-action text-sm hover:underline" href={resolve('/(app)/templates')}>
			Browse templates
		</a>
	</EmptyState>
{:else}
	<QueryState
		pending={template.isPending}
		error={template.error}
		hasData={Boolean(template.data)}
		notFound={!template.data && !template.isPending && !template.isError}
		loadingText="Loading template…"
		errorTitle="Template unavailable"
		notFoundTitle="Template not found"
		notFoundDescription="No template with this name exists in the selected organization. Check the name or publish the template first."
		actionHref="/templates"
		actionLabel="Back to templates"
	>
		{#if template.data}
			{@const tpl = template.data}
			<div class="mb-6 flex flex-wrap items-start justify-between gap-4">
				<div>
					<h1 class="text-content text-lg font-semibold">{tpl.display_name || tpl.name}</h1>
					<p class="text-content-muted text-sm">
						{tpl.description || 'No description.'}
						{#if activeVersion}
							· active version <span class="font-code text-xs">{activeVersion.name}</span>
						{:else if tpl.active_version_id}
							· active version <span class="font-code text-xs">{tpl.active_version_id}</span>
						{:else}
							· no active version yet
						{/if}
					</p>
				</div>
				<Button
					onclick={() =>
						void gotoIdentity(resolve('/(app)/templates/[name]/new-workspace', { name }))}
				>
					Create workspace
				</Button>
			</div>

			<Card class="p-5">
				<div class="flex items-center justify-between gap-4">
					<h2 class="text-content text-sm font-semibold">Versions</h2>
					<a
						class="text-action text-sm hover:underline"
						href={identity.withIdentity(resolve('/(app)/templates/[name]/versions', { name }))}
					>
						All versions
					</a>
				</div>
				<div class="mt-3">
					<QueryState
						pending={versions.isPending}
						error={versions.error}
						hasData={Boolean(versions.data)}
						empty={items.length === 0}
						loadingText="Loading versions…"
						errorTitle="Versions unavailable"
						emptyTitle="No versions published yet"
					>
						<ul class="divide-line divide-y text-sm">
							{#each items as version (version.id)}
								<li class="flex items-center justify-between gap-4 py-2">
									<span class="font-code text-xs">{version.name}</span>
									<span class="ld-status--{version.job_status}">{version.job_status}</span>
									<time class="text-content-faint text-xs" datetime={version.created_at}>
										{version.created_at}
									</time>
								</li>
							{/each}
						</ul>
					</QueryState>
				</div>
			</Card>
		{/if}
	</QueryState>
{/if}
