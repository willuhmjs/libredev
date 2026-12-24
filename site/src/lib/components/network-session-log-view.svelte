<script lang="ts">
	import { resolve } from '$app/paths';
	import Button from '$lib/components/ui/button.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import type { NetworkDecision } from '$lib/api/firewall';
	import type { NetworkSessionDetail } from '$lib/api/firewall-sessions';
	import { redactDestination, ruleLabel } from '$lib/firewall-timeline';
	import { workspaceHref } from '$lib/urls';

	interface Props {
		sessionId: string;
		session: NetworkSessionDetail | null;
		rows: NetworkDecision[];
		/** Initial session/log requests have not completed. */
		pending?: boolean;
		/** A subsequent log page is in flight. */
		loading?: boolean;
		/** Log request failure; earlier rows remain visible. */
		error?: Error | null;
		/** Session detail request failure. */
		detailError?: Error | null;
		hasMore?: boolean;
		onclose?: () => void;
		onloadmore?: () => void;
		onretry?: () => void;
	}

	let {
		sessionId,
		session,
		rows,
		pending = false,
		loading = false,
		error = null,
		detailError = null,
		hasMore = false,
		onclose,
		onloadmore,
		onretry,
	}: Props = $props();

	const orderedRows = $derived([...rows].sort((a, b) => a.sequence_number - b.sequence_number));
	const links = $derived(sessionLinks(session));

	function sessionLinks(value: NetworkSessionDetail | null): {
		workspace: `/${string}` | null;
		agent: `/${string}` | null;
	} {
		if (!value?.can_read_workspace || !value.workspace_name || !value.workspace_owner) {
			return { workspace: null, agent: null };
		}
		const workspace = workspaceHref({
			owner: value.workspace_owner,
			workspace: value.workspace_name,
		});
		return {
			workspace,
			agent: value.agent_name
				? workspaceHref({
						owner: value.workspace_owner,
						workspace: value.workspace_name,
						agent: value.agent_name,
					})
				: null,
		};
	}

	function failureMessage(value: Error): string {
		const status = (value as Error & { status?: number }).status;
		if (status === 404) {
			return 'That session does not exist or is not visible to your role.';
		}
		if (status === 403) {
			return 'You do not have permission to read this session.';
		}
		return value.message || 'Could not load the session.';
	}

	function timeTitle(raw: string): string {
		const parsed = new Date(raw);
		return Number.isNaN(parsed.getTime()) ? raw : parsed.toLocaleString();
	}

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<section
	class="border-line bg-surface mt-5 rounded-md border p-4"
	aria-label="Network session drill-down"
	data-network-session-drilldown={sessionId}
>
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div>
			<h2 class="text-content text-sm font-semibold">Session drill-down</h2>
			<p class="text-content-muted font-code text-xs">{sessionId}</p>
		</div>
		{#if onclose}
			<Button variant="ghost" onclick={onclose}>Close</Button>
		{/if}
	</div>

	{#if detailError}
		<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert" data-session-detail-error>
			{failureMessage(detailError)}
		</p>
	{:else if !session && pending}
		<p class="text-content-muted mt-3 text-sm" role="status">Loading session details…</p>
	{:else if session}
		<div class="mt-3 text-sm" data-session-detail>
			<p class="text-content">
				{session.confined_process_name || 'Agent firewall session'}
				<span class="text-content-muted">· started {session.started_at}</span>
			</p>
			<p class="text-content-muted mt-1 text-xs">
				{orderedRows.length} loaded decision{orderedRows.length === 1 ? '' : 's'} · last client sequence
				{session.last_sequence_number}
			</p>
			<div class="mt-2 flex flex-wrap gap-3 text-sm">
				{#if links.workspace}
					<a class="text-action hover:underline" href={resolve(links.workspace ?? '/')}>
						Workspace: {session.workspace_name}
					</a>
				{/if}
				{#if links.agent}
					<a class="text-action hover:underline" href={resolve(links.agent ?? '/')}>
						Agent: {session.agent_name}
					</a>
				{/if}
			</div>
			{#if !session.can_read_workspace}
				<p class="text-content-muted mt-2 text-xs" data-session-links-hidden>
					Workspace and agent links require workspace/read.
				</p>
			{:else if !links.workspace || !links.agent}
				<p class="text-content-muted mt-2 text-xs">
					The workspace or agent is no longer available.
				</p>
			{/if}
		</div>
	{/if}

	{#if error && orderedRows.length === 0}
		<EmptyState title="Session logs unavailable" description={failureMessage(error)}>
			{#if onretry}
				<Button variant="outline" onclick={onretry}>Try again</Button>
			{/if}
		</EmptyState>
	{:else if pending && orderedRows.length === 0}
		<p class="text-content-muted mt-4 text-sm" role="status">Loading session logs…</p>
	{:else if orderedRows.length === 0 && !loading}
		<EmptyState
			title="No decisions in this session"
			description="This session has no firewall decisions in the current view."
		/>
	{:else if error}
		<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert" data-session-log-error>
			Refresh failed: {error.message}
		</p>
	{/if}

	{#if orderedRows.length > 0}
		<Table>
			<caption class="sr-only">
				Firewall decisions for session {sessionId}, ascending sequence
			</caption>
			<thead>
				<tr>
					<th class={thClass}>Sequence</th>
					<th class={thClass}>Time</th>
					<th class={thClass}>Decision</th>
					<th class={thClass}>Direction</th>
					<th class={thClass}>Destination</th>
					<th class={thClass}>Rule</th>
				</tr>
			</thead>
			<tbody>
				{#each orderedRows as row (row.id)}
					<tr data-session-log-row={row.sequence_number} data-action={row.action}>
						<td class={`${tdClass} font-code text-xs`}>{row.sequence_number}</td>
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
							{redactDestination(row.destination)}{#if row.port !== null}: {row.port}{/if}
						</td>
						<td class={`${tdClass} text-content-muted`}>{ruleLabel(row)}</td>
					</tr>
				{/each}
			</tbody>
		</Table>
	{/if}

	<div class="mt-4 flex items-center gap-2">
		{#if hasMore && onloadmore && !loading}
			<Button variant="outline" onclick={onloadmore}>Load more logs</Button>
		{/if}
		{#if loading}
			<p class="text-content-muted text-sm" role="status">Loading more session logs…</p>
		{/if}
	</div>
</section>
