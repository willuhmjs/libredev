<script lang="ts">
	import { page } from '$app/state';
	import { resolve } from '$app/paths';
	import Button from '$lib/components/ui/button.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import NetworkDecisionTimeline from '$lib/components/network-decision-timeline.svelte';
	import NetworkSessionDrilldown from '$lib/components/network-session-drilldown.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { fetchOrganizationDecisions } from '$lib/api/firewall';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import {
		firewallPolicyQueryOptions,
		firewallPolicyVersionsQueryOptions,
	} from '$lib/api/queries/firewall';
	import { useOrganizationContext } from '$lib/organization-context.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import {
		applyFailure,
		applyPage,
		beginLoad,
		canLoadMore,
		initialTimeline,
		parseDecisionFilter,
		policySummary,
		resetTimeline,
		TIMELINE_PAGE_SIZE,
		type TimelineFilter,
		type TimelineState,
	} from '$lib/firewall-timeline';
	import type { User } from '$lib/api/types.gen';

	// The organization decision trail for the active organization, plus the
	// live policy as context. RBAC mirrors the server: the trail endpoint
	// narrows plain members to their own rows and widens `audit_log/read`
	// holders to the whole organization (non-members get a 403 the timeline
	// translates into membership copy); the policy panel only appears with
	// `agent_firewall/read`, so members without policy visibility still get
	// their own decisions.
	// `useOrganizationContext` snapshots `me` at setup (its documented
	// contract), so the layout data is read directly rather than through a
	// `$derived` whose value a call argument would flatten anyway.
	const context = useOrganizationContext((page.data as { me?: User | null }).me ?? null);
	const organizationId = $derived(context.organizationId);

	let timeline = $state<TimelineState>(initialTimeline());
	// Deep links: ?decision=allow|deny and ?agent_id=<uuid> pre-focus the
	// view. Read once outside the `$state` initializers: svelte-check treats
	// a `$page` read inside an initializer as an illegal store subscription.
	const initialFilter = parseDecisionFilter(page.url.searchParams.get('decision'));
	const initialAgent = page.url.searchParams.get('agent_id');
	let filter = $state<TimelineFilter>(initialFilter);
	let agentFilter = $state<string | null>(initialAgent);
	let selectedSession = $state<{ organizationId: string; sessionId: string } | null>(null);
	let versionsOpen = $state(false);

	const policyPermission = reactiveQuery(() =>
		authorizationCheckQueryOptions(
			{ action: 'read', resource: 'agent_firewall' },
			Boolean(organizationId)
		)
	);
	const policy = reactiveQuery(() => firewallPolicyQueryOptions(organizationId || undefined));
	const versions = reactiveQuery(() =>
		firewallPolicyVersionsQueryOptions(organizationId || undefined, versionsOpen)
	);

	async function load(reset: boolean): Promise<void> {
		if (timeline.loading) return;
		if (reset) timeline = resetTimeline();
		else if (!canLoadMore(timeline)) return;
		if (!organizationId) return;
		const after = timeline.cursor;
		timeline = beginLoad(timeline);
		try {
			const fetched = await fetchOrganizationDecisions(organizationId, {
				after,
				limit: TIMELINE_PAGE_SIZE,
				...(filter ? { decision: filter } : {}),
				...(agentFilter ? { agentId: agentFilter } : {}),
			});
			timeline = applyPage(timeline, fetched, TIMELINE_PAGE_SIZE);
		} catch (error) {
			timeline = applyFailure(timeline, error instanceof Error ? error : new Error(String(error)));
		}
	}

	// Organization or decision-filter changes restart paging from cursor zero.
	// The load runs off the effect's synchronous path so the state it writes
	// never re-triggers this effect.
	$effect(() => {
		const org = organizationId;
		const decision = filter;
		if (!org) {
			timeline = resetTimeline();
			return;
		}
		void decision;
		queueMicrotask(() => void load(true));
	});

	function focusAgent(event: SubmitEvent): void {
		event.preventDefault();
		const form = new FormData(event.currentTarget as HTMLFormElement);
		const raw = String(form.get('agent_id') ?? '').trim();
		agentFilter = raw === '' ? null : raw;
		timeline = resetTimeline();
		void load(true);
	}

	function clearAgent(): void {
		agentFilter = null;
		timeline = resetTimeline();
		void load(true);
	}

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<div class="mb-4 flex flex-wrap items-start justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Network decisions</h1>
		<p class="text-content-muted text-sm">
			{context.label}: agent-enforced firewall verdicts in arrival order. Members see their own
			sessions; holders of <code class="font-code text-xs">audit_log/read</code> see the whole organization.
		</p>
	</div>
	<div class="flex items-center gap-2">
		<Button
			variant="outline"
			loading={timeline.loading}
			disabled={!organizationId}
			onclick={() => void load(true)}
		>
			Refresh
		</Button>
		<a
			class="text-content-muted hover:text-content text-sm underline"
			href={resolve('/(app)/audit')}
		>
			Audit log
		</a>
	</div>
</div>

{#if !organizationId}
	<EmptyState
		title="No organization selected"
		description="Pick an organization in the switcher to load its network decision trail."
	/>
{:else}
	{#if policy.data}
		<section
			class="border-line bg-surface mb-5 rounded-md border p-4"
			aria-label="Firewall policy context"
			data-policy-context
		>
			<div class="flex flex-wrap items-center justify-between gap-3">
				<p class="text-content text-sm font-medium">
					Firewall policy: {policySummary(policy.data)}
					<span class="text-content-muted">
						· {policy.data.rules.length} rule{policy.data.rules.length === 1 ? '' : 's'}
						{#if policy.data.updated_at}
							· updated {policy.data.updated_at}
						{/if}
					</span>
				</p>
				<div class="flex items-center gap-2">
					<Button variant="ghost" onclick={() => (versionsOpen = !versionsOpen)}>
						{versionsOpen ? 'Hide' : 'Publish history'}
					</Button>
					<a
						class="text-content-muted hover:text-content text-sm underline"
						href={resolve('/(app)/audit')}
					>
						Policy audit events
					</a>
				</div>
			</div>
			{#if versionsOpen}
				{#if versions.isPending}
					<p class="text-content-muted mt-3 text-sm" role="status">Loading versions…</p>
				{:else if versions.isError}
					<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
						Could not load publish history.
					</p>
				{:else if (versions.data ?? []).length === 0}
					<p class="text-content-muted mt-3 text-sm">No published versions recorded.</p>
				{:else}
					<Table>
						<caption class="sr-only">Published firewall policy versions</caption>
						<thead>
							<tr>
								<th class={thClass}>Version</th>
								<th class={thClass}>State</th>
								<th class={thClass}>Default</th>
								<th class={thClass}>Published</th>
							</tr>
						</thead>
						<tbody>
							{#each versions.data ?? [] as version (version.version)}
								<tr>
									<td class={`${tdClass} font-medium`}>v{version.version}</td>
									<td class={tdClass}>{version.enabled ? 'enforced' : 'disabled'}</td>
									<td class={tdClass}>{version.default_action}</td>
									<td class={`${tdClass} font-code text-xs`}>{version.created_at}</td>
								</tr>
							{/each}
						</tbody>
					</Table>
				{/if}
			{/if}
		</section>
	{:else if policy.isError || policyPermission.data?.allowed === false}
		<p class="text-content-muted mb-5 text-sm" role="note" data-policy-hidden>
			Policy visibility requires <code class="font-code text-xs">agent_firewall/read</code>. The
			trail below still covers every decision your role can read.
		</p>
	{/if}

	<form class="mb-5 flex flex-wrap items-end gap-2" onsubmit={focusAgent}>
		<div>
			<label class="text-content-muted mb-1 block text-xs" for="agent-focus">
				Narrow to one agent (uuid)
			</label>
			<input
				class="border-line bg-surface text-content rounded-md border px-3 py-1.5 text-sm"
				id="agent-focus"
				name="agent_id"
				placeholder="agent uuid"
				value={agentFilter ?? ''}
			/>
		</div>
		<Button type="submit" variant="secondary" disabled={!organizationId}>Narrow</Button>
	</form>

	<NetworkDecisionTimeline
		rows={timeline.rows}
		pending={timeline.pending}
		loading={timeline.loading}
		error={timeline.error}
		hasMore={timeline.hasMore}
		truncated={timeline.truncated}
		{filter}
		{agentFilter}
		onloadmore={() => void load(false)}
		onretry={() => void load(true)}
		onfilter={(next) => (filter = next)}
		onclearagent={clearAgent}
		onselectsession={(sessionId) =>
			(selectedSession = organizationId ? { organizationId, sessionId } : null)}
	/>
	{#if selectedSession && selectedSession.organizationId === organizationId}
		<NetworkSessionDrilldown
			organizationId={selectedSession.organizationId}
			sessionId={selectedSession.sessionId}
			onclose={() => (selectedSession = null)}
		/>
	{/if}
{/if}
