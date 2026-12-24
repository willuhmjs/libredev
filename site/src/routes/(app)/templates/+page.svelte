<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { queryOptions } from '@tanstack/svelte-query';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { listBuilderBases } from '$lib/api/template-builder';
	import { organizationsQueryOptions } from '$lib/api/queries/directories';
	import { templateExamplesQueryOptions, templatesQueryOptions } from '$lib/api/queries/templates';
	import { starterPublishHref } from '$lib/template-starters';
	import { withTemplateIdentity } from '$lib/template-identity';
	import { organizationLabel } from '$lib/stores/organization.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import { CONTROL_PLANE_DESCRIPTION, CONTROL_PLANE_TITLE, errorPresentation } from '$lib/status';

	const templates = reactiveQuery(templatesQueryOptions);
	const examples = reactiveQuery(templateExamplesQueryOptions);
	// The unfiltered list spans every organization the caller belongs to and
	// names repeat across organizations, so each row shows its organization
	// and links carry `?organization=<id>&template=<id>` — identity is never
	// re-guessed on the destination page.
	const organizations = reactiveQuery(organizationsQueryOptions);
	const organizationLabels = $derived(
		new Map((organizations.data ?? []).map((org) => [org.id, organizationLabel(org)]))
	);
	const organizationLabelFor = (id: string) => organizationLabels.get(id) || id;
	// The builder catalog 404s while the deployment disables the builder, so
	// a successful probe is the honest signal for offering the wizard entry.
	const builderProbe = reactiveQuery(() =>
		queryOptions({
			queryKey: ['templates', 'builder', 'bases'],
			queryFn: listBuilderBases,
			staleTime: 600_000,
			retry: 0,
		})
	);
	const builderEnabled = $derived(Boolean(builderProbe.data?.bases.length));
	const items = $derived(templates.data?.items ?? []);
	const exampleItems = $derived(examples.data?.examples ?? []);
	const failure = $derived(errorPresentation(templates.error, true));
	const examplesFailure = $derived(errorPresentation(examples.error, true));

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<div class="mb-6 flex items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Templates</h1>
		<p class="text-content-muted text-sm">
			Published infrastructure definitions for new workspaces.
		</p>
	</div>
	<div class="flex items-center gap-3">
		{#if builderEnabled}
			<Button variant="outline" onclick={() => void goto(resolve('/(app)/templates/new/builder'))}>
				Build a template
			</Button>
		{/if}
		<Button variant="secondary" onclick={() => void goto(resolve('/(app)/templates/new'))}>
			New template
		</Button>
	</div>
</div>

<QueryState
	pending={templates.isPending}
	error={templates.error}
	hasData={Boolean(templates.data)}
	empty={items.length === 0}
	loadingText="Loading templates…"
	loadingVariant="table"
	loadingRows={5}
	onRetry={() => void templates.refetch()}
	errorTitle={failure.kind === 'unavailable' ? CONTROL_PLANE_TITLE : 'Templates unavailable'}
	errorDescription={failure.kind === 'unavailable' ? CONTROL_PLANE_DESCRIPTION : undefined}
	notFoundTitle={CONTROL_PLANE_TITLE}
	notFoundDescription={CONTROL_PLANE_DESCRIPTION}
	emptyTitle="No templates published yet"
	emptyDescription="Publish a template, or pick a starter below, to make it available for new workspaces."
>
	<Table>
		<caption class="sr-only">Published templates</caption>
		<thead>
			<tr>
				<th class={thClass}>Name</th>
				<th class={thClass}>Organization</th>
				<th class={thClass}>Description</th>
				<th class={thClass}>Active version</th>
				<th class={thClass}>Updated</th>
			</tr>
		</thead>
		<tbody>
			{#each items as tpl (tpl.id)}
				<tr>
					<td class={tdClass}>
						<a
							class="text-action font-medium hover:underline"
							href={withTemplateIdentity(
								resolve('/(app)/templates/[name]', { name: tpl.name }),
								tpl.organization_id,
								tpl.id
							)}
						>
							{tpl.display_name || tpl.name}
						</a>
					</td>
					<td class={`${tdClass} text-content-muted`}>
						{organizationLabelFor(tpl.organization_id)}
					</td>
					<td class={`${tdClass} text-content-muted max-w-md truncate`}>
						{tpl.description || '—'}
					</td>
					<td class={`${tdClass} font-code text-xs`}>
						{tpl.active_version_id ?? 'None'}
					</td>
					<td class={`${tdClass} text-content-muted`}>{tpl.updated_at}</td>
				</tr>
			{/each}
		</tbody>
	</Table>
</QueryState>

<section class="mt-10" aria-labelledby="starter-catalog-heading">
	<h2 id="starter-catalog-heading" class="text-content text-sm font-semibold">Starter templates</h2>
	<p class="text-content-muted mt-1 max-w-3xl text-sm">
		Embedded starters served by the delivered examples API. Choosing one opens the publish form
		pre-filled with the starter; the import runs, the first version activates, and creation
		continues with the new template selected.
	</p>
	<div class="mt-3">
		<QueryState
			pending={examples.isPending}
			error={examples.error}
			hasData={Boolean(examples.data)}
			empty={exampleItems.length === 0}
			loadingText="Loading starters…"
			loadingVariant="list"
			loadingRows={3}
			onRetry={() => void examples.refetch()}
			errorTitle={examplesFailure.kind === 'unavailable'
				? CONTROL_PLANE_TITLE
				: 'Starter catalog unavailable'}
			errorDescription={examplesFailure.kind === 'unavailable'
				? CONTROL_PLANE_DESCRIPTION
				: undefined}
			emptyTitle="No starters shipped"
			emptyDescription="This control plane ships without embedded starters; publish a template instead."
		>
			<ul class="grid gap-3 md:grid-cols-2">
				{#each exampleItems as example (example.id)}
					<li>
						<Card class="flex h-full flex-col gap-2 p-4">
							<div class="flex flex-wrap items-center justify-between gap-2">
								<span class="text-content text-sm font-medium">{example.name}</span>
								<span class="font-code text-content-faint text-xs">{example.path}</span>
							</div>
							<p class="text-content-muted text-sm">{example.description}</p>
							{#if example.tags.length > 0}
								<div class="flex gap-1.5">
									{#each example.tags as tag (tag)}
										<span
											class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs"
										>
											{tag}
										</span>
									{/each}
								</div>
							{/if}
							<div class="mt-auto flex justify-end pt-1">
								<Button
									variant="secondary"
									size="sm"
									onclick={() => void goto(resolve(starterPublishHref(example.id)))}
								>
									Use this starter
								</Button>
							</div>
						</Card>
					</li>
				{/each}
			</ul>
		</QueryState>
	</div>
</section>
