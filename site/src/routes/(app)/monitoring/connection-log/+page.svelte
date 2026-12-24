<script lang="ts">
	import { page } from '$app/state';
	import { resolve } from '$app/paths';
	import Button from '$lib/components/ui/button.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { getConnectionLogs, MAX_CONNECTION_PAGE } from '$lib/api/connection-log';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import { reactiveQuery } from '$lib/query.svelte';
	import {
		applyFailure,
		applyPage,
		beginLoad,
		canLoadMore,
		CONNECTION_METHODS,
		CONNECTION_PAGE_SIZE,
		formatSessionLength,
		formatTransfer,
		initialPager,
		isOngoing,
		METHOD_LABELS,
		parseMethodFilter,
		parseStatusFilter,
		parseUserFilter,
		redactCredentials,
		resetPager,
		type ConnectionPageFilters,
		type ConnectionPagerState,
	} from '$lib/connection-log';
	import {
		UNKNOWN_INSIGHTS_USER_LABEL,
		UNKNOWN_INSIGHTS_USER_NOTE,
	} from '$lib/insights-dashboard';
	import { userHref, workspaceHref } from '$lib/urls';
	import { CONTROL_PLANE_DESCRIPTION, CONTROL_PLANE_TITLE, errorPresentation } from '$lib/status';
	import type { ConnectionLogEntry, ConnectionMethod } from '$lib/api/connection-log';

	// The real connection log: SSH, terminal/IDE (reconnecting PTY),
	// workspace-app, port-forward, and tunnel sessions over the server's
	// `/connectionlog` endpoint. RBAC mirrors the server: plain members get
	// only their own sessions, `audit_log/read` widens to every session in
	// the holder's organizations, and the deployment owner reads site-wide.
	// The `audit_log` authorization check only tunes the explanatory copy —
	// the server never trusts the client about scope.
	// Deep links: ?method=, ?status=, and ?user= pre-apply the filters.
	// Read once outside the `$state` initializers (the network-page rule:
	// a `$page` read inside an initializer is an illegal subscription).
	const initialFilters: ConnectionPageFilters = {
		method: parseMethodFilter(page.url.searchParams.get('method')),
		status: parseStatusFilter(page.url.searchParams.get('status')),
		username: parseUserFilter(page.url.searchParams.get('user')),
	};
	let filters = $state<ConnectionPageFilters>(initialFilters);
	// Form drafts are plain strings (selects and inputs bind strings); the
	// parse helpers validate them into the typed filter on Apply.
	let draft = $state({
		method: initialFilters.method ?? '',
		status: initialFilters.status ?? '',
		username: initialFilters.username ?? '',
	});
	let pager = $state<ConnectionPagerState>(initialPager());

	const auditPermission = reactiveQuery(() =>
		authorizationCheckQueryOptions({ action: 'read', resource: 'audit_log' })
	);

	async function load(reset: boolean): Promise<void> {
		if (pager.loading) return;
		if (reset) pager = resetPager();
		else if (!canLoadMore(pager)) return;
		pager = beginLoad(pager);
		try {
			const fetched = await getConnectionLogs({
				limit: CONNECTION_PAGE_SIZE,
				...(pager.cursor ? { after: pager.cursor } : {}),
				...(filters.method ? { method: filters.method } : {}),
				...(filters.status ? { status: filters.status } : {}),
				...(filters.username ? { username: filters.username } : {}),
			});
			pager = applyPage(pager, fetched);
		} catch (error) {
			pager = applyFailure(pager, error instanceof Error ? error : new Error(String(error)));
		}
	}

	// Filter changes restart paging from cursor zero. The load runs off the
	// effect's synchronous path so the state it writes never re-triggers it.
	$effect(() => {
		const snapshot = JSON.stringify(filters);
		void snapshot;
		queueMicrotask(() => void load(true));
	});

	function applyFilters(event: SubmitEvent): void {
		event.preventDefault();
		filters = {
			method: parseMethodFilter(draft.method),
			status: parseStatusFilter(draft.status),
			username: parseUserFilter(draft.username),
		};
	}

	function clearFilters(): void {
		draft = { method: '', status: '', username: '' };
		filters = { method: null, status: null, username: null };
	}

	const filtering = $derived(Boolean(filters.method || filters.status || filters.username));
	const failure = $derived(errorPresentation(pager.error, true));
	const rows = $derived(pager.rows);
	// One stable "now" per render pass keeps ongoing-session durations
	// deterministic instead of ticking on every unrelated re-render.
	const now = $derived(Date.now());

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';

	function workspaceLink(row: ConnectionLogEntry): `/${string}` | null {
		if (!row.workspace_name || !row.workspace_owner) return null;
		return workspaceHref({ owner: row.workspace_owner, workspace: row.workspace_name });
	}

	function agentLink(row: ConnectionLogEntry): `/${string}` | null {
		const base = workspaceLink(row);
		if (!base || !row.agent_name || !row.workspace_owner || !row.workspace_name) return null;
		return workspaceHref({
			owner: row.workspace_owner,
			workspace: row.workspace_name,
			agent: row.agent_name,
		});
	}

	function methodLabel(method: ConnectionMethod): string {
		return METHOD_LABELS[method] ?? method;
	}
</script>

<div class="mb-4 flex flex-wrap items-start justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Connection log</h1>
		<p class="text-content-muted text-sm">
			SSH, terminal/IDE, workspace-app, port-forward, and tunnel sessions, newest first.
			{#if auditPermission.data?.allowed}
				Your <code class="font-code text-xs">audit_log/read</code> grant covers every session in your
				organizations.
			{:else}
				Members see their own sessions; holders of
				<code class="font-code text-xs">audit_log/read</code> see every session in their organizations.
			{/if}
		</p>
	</div>
	<Button variant="outline" loading={pager.loading} onclick={() => void load(true)}>Refresh</Button>
</div>

<form class="mb-4 flex flex-wrap items-end gap-2" onsubmit={applyFilters}>
	<div>
		<label class="text-content-muted mb-1 block text-xs" for="cl-method">Method</label>
		<select
			class="border-line bg-surface text-content rounded-md border px-3 py-1.5 text-sm"
			id="cl-method"
			name="method"
			bind:value={draft.method}
		>
			<option value="">All methods</option>
			{#each CONNECTION_METHODS as method (method)}
				<option value={method}>{METHOD_LABELS[method]}</option>
			{/each}
		</select>
	</div>
	<div>
		<label class="text-content-muted mb-1 block text-xs" for="cl-status">Status</label>
		<select
			class="border-line bg-surface text-content rounded-md border px-3 py-1.5 text-sm"
			id="cl-status"
			name="status"
			bind:value={draft.status}
		>
			<option value="">Any status</option>
			<option value="ongoing">Ongoing</option>
			<option value="completed">Completed</option>
		</select>
	</div>
	<div class="min-w-52">
		<label class="text-content-muted mb-1 block text-xs" for="cl-user">Username</label>
		<Input
			id="cl-user"
			name="user"
			bind:value={draft.username}
			autocomplete="off"
			placeholder="filter by username"
		/>
	</div>
	<div class="flex items-center gap-2">
		<Button type="submit" variant="secondary">Apply</Button>
		{#if filtering}
			<Button variant="ghost" onclick={clearFilters}>Clear</Button>
		{/if}
	</div>
</form>

{#if filtering}
	<p class="text-content-muted mb-4 text-sm" role="status">
		Filtering by
		{#if filters.method}<code class="font-code text-xs">method:{filters.method}</code>{/if}
		{#if filters.status}<code class="font-code text-xs">status:{filters.status}</code>{/if}
		{#if filters.username}<code class="font-code text-xs">username:{filters.username}</code>{/if}
	</p>
{/if}

<QueryState
	pending={pager.pending}
	error={pager.error}
	hasData={!pager.pending}
	empty={rows.length === 0}
	loadingText="Loading connections…"
	loadingVariant="table"
	loadingRows={8}
	onRetry={() => void load(true)}
	errorTitle={failure.kind === 'unavailable' ? CONTROL_PLANE_TITLE : 'Connection log unavailable'}
	errorDescription={failure.kind === 'unavailable'
		? CONTROL_PLANE_DESCRIPTION
		: (failure.description ?? 'The request failed. Try again.')}
	emptyTitle={filtering ? 'No matching connections' : 'No connections recorded'}
	emptyDescription={filtering
		? 'Nothing matches the current filter. Clear it to see every session your role can read.'
		: 'SSH, terminal, app, port-forward, and tunnel sessions appear here as they happen.'}
>
	<Table>
		<caption class="sr-only">Workspace connections</caption>
		<thead>
			<tr>
				<th class={thClass}>Connect</th>
				<th class={thClass}>Method</th>
				<th class={thClass}>User</th>
				<th class={thClass}>Workspace</th>
				<th class={thClass}>Agent</th>
				<th class={thClass}>Source</th>
				<th class={thClass}>Session</th>
			</tr>
		</thead>
		<tbody>
			{#each rows as row (row.id)}
				<tr data-connection-row={row.method} data-ongoing={isOngoing(row)}>
					<td class={`${tdClass} font-code text-xs whitespace-nowrap`}>
						<time datetime={row.connect_time}>{row.connect_time}</time>
					</td>
					<td class={`${tdClass} font-medium`}>{methodLabel(row.method)}</td>
					<td class={tdClass}>
						{#if row.user_id === null}
							<span class="text-content-muted">{UNKNOWN_INSIGHTS_USER_LABEL}</span>
							<span class="text-content-muted block text-xs">{UNKNOWN_INSIGHTS_USER_NOTE}</span>
						{:else if row.username}
							<a class="text-content hover:underline" href={resolve(userHref(row.username))}>
								{row.username}
							</a>
						{:else}
							<span class="text-content-muted">Deleted user</span>
						{/if}
					</td>
					<td class={tdClass}>
						{#if workspaceLink(row)}
							<a class="text-content hover:underline" href={resolve(workspaceLink(row) ?? '/')}>
								{row.workspace_name}
							</a>
						{:else}
							<span class="text-content-muted">Deleted workspace</span>
						{/if}
					</td>
					<td class={tdClass}>
						{#if agentLink(row)}
							<a class="text-content hover:underline" href={resolve(agentLink(row) ?? '/')}>
								{row.agent_name}
							</a>
						{:else if row.agent_name}
							{row.agent_name}
						{:else}
							<span class="text-content-muted">—</span>
						{/if}
					</td>
					<td class={`${tdClass} font-code text-xs`}>
						{row.ip ?? '—'}
						{#if row.user_agent}
							<span
								class="text-content-muted block max-w-56 truncate text-xs"
								title={redactCredentials(row.user_agent)}
							>
								{redactCredentials(row.user_agent)}
							</span>
						{/if}
						{#if row.destination}
							<span
								class="text-content-muted block max-w-56 truncate text-xs"
								title={redactCredentials(row.destination)}
							>
								{redactCredentials(row.destination)}
							</span>
						{/if}
					</td>
					<td class={tdClass}>
						{#if isOngoing(row)}
							<span class="text-content font-medium" data-status="ongoing">Ongoing</span>
						{:else}
							<span data-status="completed">Completed</span>
							{#if row.code !== null}
								<span class="text-content-muted text-xs">code {row.code}</span>
							{/if}
						{/if}
						<span class="text-content-muted block text-xs">
							{formatSessionLength(row, now)} · {formatTransfer(row.rx_bytes, row.tx_bytes)}
						</span>
						{#if row.disconnect_reason}
							<span
								class="text-content-muted block max-w-56 truncate text-xs"
								title={redactCredentials(row.disconnect_reason)}
							>
								{redactCredentials(row.disconnect_reason)}
							</span>
						{/if}
					</td>
				</tr>
			{/each}
		</tbody>
	</Table>

	<div class="mt-4 flex flex-wrap items-center justify-between gap-3">
		<p class="text-content-muted text-sm" role="status" data-row-count>
			{rows.length} of {pager.total}
			{#if pager.total >= pager.totalCap}(count capped at {pager.totalCap}){/if}
			connections{#if pager.truncated}
				· row cap reached, narrow the filter to page past{/if}
		</p>
		{#if pager.hasMore && !pager.truncated}
			<Button variant="outline" loading={pager.loading} onclick={() => void load(false)}>
				Load more
			</Button>
		{/if}
	</div>
</QueryState>

<p class="text-content-muted mt-6 text-sm">
	The immutable change trail lives in the
	<a class="hover:text-content underline" href={resolve('/(app)/audit')}>audit log</a>. Page size is
	capped server-side at {MAX_CONNECTION_PAGE}.
</p>
