<script lang="ts">
	import Button from '$lib/components/ui/button.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { auditLogsQueryOptions } from '$lib/api/queries/directories';
	import {
		AUDIT_FILTER_KEYS,
		formatAuditFilterQuery,
		parseAuditFilterQuery,
	} from '$lib/audit-filter';
	import { reactiveQuery } from '$lib/query.svelte';
	import { CONTROL_PLANE_DESCRIPTION, CONTROL_PLANE_TITLE, errorPresentation } from '$lib/status';

	// The input speaks the server's `q` grammar (key:value terms). Applying
	// commits the validated draft, which changes the query key and refetches;
	// clearing commits an empty filter and returns to the unfiltered log.
	let draft = $state('');
	let applied = $state('');
	let filterError = $state<string | null>(null);

	const logs = reactiveQuery(() => auditLogsQueryOptions(applied ? { q: applied } : {}));
	const entries = $derived(logs.data ?? []);
	const failure = $derived(errorPresentation(logs.error, true));
	const unavailable = $derived(failure.kind === 'unavailable');

	function applyFilter(event: SubmitEvent) {
		event.preventDefault();
		const parsed = parseAuditFilterQuery(draft);
		if (!parsed.ok) {
			filterError = parsed.error;
			return;
		}
		filterError = null;
		applied = formatAuditFilterQuery(parsed.terms);
	}

	function clearFilter(): void {
		draft = '';
		applied = '';
		filterError = null;
	}

	// Local until a shared time-formatting helper lands: the raw wire stamp
	// stays visible while the absolute local reading rides the title.
	function timeTitle(raw: string): string {
		const parsed = new Date(raw);
		return Number.isNaN(parsed.getTime()) ? raw : parsed.toLocaleString();
	}

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<div class="mb-4 flex flex-wrap items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Audit log</h1>
		<p class="text-content-muted text-sm">Who changed what, with immutable history.</p>
	</div>
	<Button variant="outline" loading={logs.isFetching} onclick={() => void logs.refetch()}>
		Refresh
	</Button>
</div>

<form class="mb-4 flex flex-wrap items-start gap-2" onsubmit={applyFilter}>
	<div class="min-w-72 flex-1">
		<label class="sr-only" for="audit-filter">Filter audit entries</label>
		<Input
			id="audit-filter"
			name="q"
			bind:value={draft}
			autocomplete="off"
			placeholder="Filter, e.g. action:login username:ada"
			aria-invalid={filterError !== null}
			aria-describedby={filterError ? 'audit-filter-error' : undefined}
		/>
		<p class="text-content-muted mt-1 text-xs">
			Key:value terms (spaces quoted). Supported:
			<code class="font-code">{AUDIT_FILTER_KEYS.join(' ')}</code>
		</p>
	</div>
	<div class="flex items-center gap-2">
		<Button type="submit" variant="secondary">Apply</Button>
		{#if applied || draft}
			<Button variant="ghost" onclick={clearFilter}>Clear</Button>
		{/if}
	</div>
</form>

{#if filterError}
	<p id="audit-filter-error" class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
		{filterError}
	</p>
{/if}
{#if applied}
	<p class="text-content-muted mb-4 text-sm" role="status">
		Filtering by <code class="font-code text-xs">{applied}</code>
	</p>
{/if}

<QueryState
	pending={logs.isPending}
	error={logs.error}
	hasData={logs.data !== undefined}
	empty={entries.length === 0}
	loadingText="Loading audit log…"
	loadingVariant="table"
	loadingRows={8}
	onRetry={() => void logs.refetch()}
	errorTitle={unavailable ? CONTROL_PLANE_TITLE : 'Audit log unavailable'}
	errorDescription={unavailable ? CONTROL_PLANE_DESCRIPTION : failure.description}
	notFoundTitle={CONTROL_PLANE_TITLE}
	notFoundDescription={CONTROL_PLANE_DESCRIPTION}
	emptyTitle={applied ? 'No matching audit entries' : 'No audit entries yet'}
	emptyDescription={applied
		? 'Nothing matches the current filter. Clear it to see the full log.'
		: 'Every mutating API call records an immutable audit entry.'}
>
	<Table>
		<thead>
			<tr>
				<th class={thClass}>Time</th>
				<th class={thClass}>User</th>
				<th class={thClass}>Action</th>
				<th class={thClass}>Resource</th>
				<th class={thClass}>Status</th>
			</tr>
		</thead>
		<tbody>
			{#each entries as entry (entry.id)}
				<tr>
					<td class={`${tdClass} font-code text-xs`}>
						<time datetime={entry.time} title={timeTitle(entry.time)}>{entry.time}</time>
					</td>
					<td class={tdClass}>{entry.user?.username ?? '—'}</td>
					<td class={`${tdClass} font-medium`}>{entry.action}</td>
					<td class={`${tdClass} text-content-muted`}>{entry.resource_type}</td>
					<td class={tdClass}>{entry.status_code}</td>
				</tr>
			{/each}
		</tbody>
	</Table>
</QueryState>
