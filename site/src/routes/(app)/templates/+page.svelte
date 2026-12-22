<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import Button from '$lib/components/ui/button.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { templatesQueryOptions } from '$lib/api/queries/templates';
	import { reactiveQuery } from '$lib/query.svelte';
	import { CONTROL_PLANE_DESCRIPTION, CONTROL_PLANE_TITLE, errorPresentation } from '$lib/status';

	const templates = reactiveQuery(templatesQueryOptions);
	const items = $derived($templates.data?.items ?? []);
	const failure = $derived(errorPresentation($templates.error, true));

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
	<Button variant="secondary" onclick={() => void goto(resolve('/(app)/templates/new'))}>
		New template
	</Button>
</div>

<QueryState
	pending={$templates.isPending}
	error={$templates.error}
	hasData={Boolean($templates.data)}
	empty={items.length === 0}
	loadingText="Loading templates…"
	errorTitle={failure.kind === 'unavailable' ? CONTROL_PLANE_TITLE : 'Templates unavailable'}
	errorDescription={failure.kind === 'unavailable' ? CONTROL_PLANE_DESCRIPTION : undefined}
	notFoundTitle={CONTROL_PLANE_TITLE}
	notFoundDescription={CONTROL_PLANE_DESCRIPTION}
	emptyTitle="No templates published yet"
	emptyDescription="Publish a template to make it available for new workspaces."
>
	<Table>
		<caption class="sr-only">Published templates</caption>
		<thead>
			<tr>
				<th class={thClass}>Name</th>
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
							href={resolve('/(app)/templates/[name]', { name: tpl.name })}
						>
							{tpl.display_name || tpl.name}
						</a>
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
