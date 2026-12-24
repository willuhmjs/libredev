<script lang="ts">
	import Button from '$lib/components/ui/button.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import type { NetworkDecision } from '$lib/api/firewall';
	import {
		redactDestination,
		ruleLabel,
		summarize,
		trailPermissionNotice,
		type TimelineFilter,
	} from '$lib/firewall-timeline';

	/**
	 * The network-decision timeline: real agent-enforced allow/deny rows in
	 * server-arrival order with the sequence-cursor "load newer" affordance.
	 * Purely presentational — cursor ownership lives in the page (through
	 * `$lib/firewall-timeline`), so this component renders in tests and in
	 * any embedding surface.
	 */
	interface Props {
		rows: NetworkDecision[];
		/** Nothing has loaded yet: skeleton/status copy. */
		pending?: boolean;
		/** A page is in flight (Refresh / Load newer). */
		loading?: boolean;
		error?: Error | null;
		/** The last page was full; more newer rows may exist. */
		hasMore?: boolean;
		/** The render cap was hit; appends stopped. */
		truncated?: boolean;
		/** Active decision filter, if any. */
		filter?: TimelineFilter;
		/** Agent id the trail is narrowed to, if any. */
		agentFilter?: string | null;
		onloadmore?: () => void;
		onretry?: () => void;
		onfilter?: (next: TimelineFilter) => void;
		onclearagent?: () => void;
		/** Open the owner/auditor-scoped session drill-down for a row. */
		onselectsession?: (sessionId: string) => void;
	}

	let {
		rows,
		pending = false,
		loading = false,
		error = null,
		hasMore = false,
		truncated = false,
		filter = null,
		agentFilter = null,
		onloadmore,
		onretry,
		onfilter,
		onclearagent,
		onselectsession,
	}: Props = $props();

	const counts = $derived(summarize(rows));
	const showLoadMore = $derived(hasMore && !truncated && !loading);

	// Local until a shared time-formatting helper lands (same posture as the
	// audit page): the raw wire stamp rides visibly, the local reading in
	// the title.
	function timeTitle(raw: string): string {
		const parsed = new Date(raw);
		return Number.isNaN(parsed.getTime()) ? raw : parsed.toLocaleString();
	}

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';

	function chipClass(active: boolean): string {
		return active
			? 'rounded-md border border-line bg-surface px-3 py-1 text-sm text-content'
			: 'text-content-muted hover:text-content rounded-md border border-transparent px-3 py-1 text-sm';
	}
</script>

<div class="flex flex-wrap items-center justify-between gap-3" data-firewall-summary>
	<p class="text-content-muted text-sm" role="status">
		{rows.length} decision{rows.length === 1 ? '' : 's'} loaded —
		<span class="text-content">{counts.allowed} allowed</span>,
		<span class="text-content">{counts.denied} denied</span>
	</p>
	<div class="flex items-center gap-1" role="group" aria-label="Filter decisions">
		<button class={chipClass(filter === null)} data-filter="all" onclick={() => onfilter?.(null)}>
			All
		</button>
		<button
			class={chipClass(filter === 'allow')}
			data-filter="allow"
			aria-pressed={filter === 'allow'}
			onclick={() => onfilter?.('allow')}
		>
			Allows
		</button>
		<button
			class={chipClass(filter === 'deny')}
			data-filter="deny"
			aria-pressed={filter === 'deny'}
			onclick={() => onfilter?.('deny')}
		>
			Denies
		</button>
		{#if agentFilter && onclearagent}
			<button class={chipClass(true)} data-clear-agent onclick={onclearagent}>
				agent {agentFilter.slice(0, 8)}… ×
			</button>
		{/if}
	</div>
</div>

{#if error && rows.length === 0}
	<EmptyState
		title="Network decision trail unavailable"
		description={trailPermissionNotice(error) ??
			error?.message ??
			'Could not load the decision trail.'}
	>
		{#if onretry}
			<Button variant="outline" onclick={onretry}>Try again</Button>
		{/if}
	</EmptyState>
{:else if error && rows.length > 0}
	<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert" data-firewall-error>
		Refresh failed: {error.message}
	</p>
{:else if pending}
	<p class="text-content-muted mt-3 text-sm" role="status">Loading network decisions…</p>
{:else if rows.length === 0}
	<EmptyState
		title={filter || agentFilter ? 'No matching network decisions' : 'No network decisions yet'}
		description={filter || agentFilter
			? 'Nothing matches the current filters. Clear them to see the full trail.'
			: 'Decisions appear as agents enforce the organization firewall policy.'}
	/>
{:else if truncated}
	<p class="text-[var(--ld-warning, var(--ld-danger))] mt-3 text-sm" data-firewall-truncated>
		Showing the first {rows.length} decisions in this view; narrow with the filters or the agent timeline.
	</p>
{/if}

{#if rows.length > 0}
	<Table>
		<caption class="sr-only">Network firewall decisions in server arrival order</caption>
		<thead>
			<tr>
				<th class={thClass}>Time</th>
				<th class={thClass}>Decision</th>
				<th class={thClass}>Direction</th>
				<th class={thClass}>Destination</th>
				<th class={thClass}>Rule</th>
				<th class={thClass}>Policy</th>
				<th class={thClass}>Agent</th>
				<th class={thClass}>Session</th>
			</tr>
		</thead>
		<tbody>
			{#each rows as row (row.id)}
				<tr data-action={row.action}>
					<td class={`${tdClass} font-code text-xs whitespace-nowrap`}>
						<time datetime={row.captured_at} title={timeTitle(row.captured_at)}>
							{row.captured_at}
						</time>
					</td>
					<td class={`${tdClass} font-medium`}>
						<span data-decision-badge={row.action}>{row.action}</span>
					</td>
					<td class={`${tdClass} text-content-muted`}>{row.direction} · {row.protocol}</td>
					<td class={`${tdClass} font-code text-xs`}>
						{redactDestination(row.destination)}{#if row.port !== null}<span
								class="text-content-muted"
							>
								:{row.port}
							</span>{/if}
					</td>
					<td class={`${tdClass} text-content-muted`}>{ruleLabel(row)}</td>
					<td class={`${tdClass} text-content-muted`}>
						{row.policy_version === null ? '—' : `v${row.policy_version}`}
					</td>
					<td class={`${tdClass} font-code text-xs`} title={row.agent_id}>
						{row.agent_id.slice(0, 8)}…
					</td>
					<td class={`${tdClass} font-code text-xs`}>
						{#if onselectsession}
							<button
								type="button"
								class="text-action hover:underline"
								data-session-drilldown={row.session_id}
								title={row.session_id}
								onclick={() => onselectsession?.(row.session_id)}
							>
								{row.session_id.slice(0, 8)}…
							</button>
						{:else}
							<span title={row.session_id}>{row.session_id.slice(0, 8)}…</span>
						{/if}
					</td>
				</tr>
			{/each}
		</tbody>
	</Table>

	<div class="mt-4 flex items-center gap-2">
		{#if showLoadMore && onloadmore}
			<Button variant="outline" data-firewall-load-more onclick={onloadmore}>Load newer</Button>
		{/if}
		{#if loading}
			<p class="text-content-muted text-sm" role="status">Loading…</p>
		{/if}
	</div>
{/if}
