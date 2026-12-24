<script lang="ts">
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import {
		accessUrlProbeSummary,
		getHealthReport,
		websocketProbeSummary,
		type HealthSettings,
	} from '$lib/api/health';
	import {
		healthQueryOptions,
		healthSettingsQueryOptions,
		metaKeys,
		updateHealthSettingsMutationOptions,
	} from '$lib/api/queries/meta';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';
	import type { HealthSection, HealthSeverity } from '$lib/api/types.gen';
	import Button from '$lib/components/ui/button.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Table from '$lib/components/ui/table.svelte';

	const queryClient = useQueryClient();
	const health = createQuery(() => healthQueryOptions());
	// The mute list is the write surface's source of truth: report sections
	// carry server-marked `dismissed` flags, but the switches reflect the
	// persisted settings so a failed save visibly reverts.
	const settings = createQuery(() => healthSettingsQueryOptions());
	// Writes need the site-scoped deployment update grant; the server is the
	// authority and a stale allow still lands as a clean 403.
	const canManage = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'update', resource: 'deployment' })
	);
	const mute = createMutation(() => updateHealthSettingsMutationOptions());
	// Manual retest: `?force=true` rebuilds the report past the server's
	// cache (re-running the access-surface probes), and the forced response
	// is published straight into the polling query's cache slot.
	const rerun = createMutation(() => ({
		mutationFn: () => getHealthReport(true),
		onSuccess: (report) => {
			queryClient.setQueryData(metaKeys.health(), report);
		},
	}));
	const rerunError = $derived(
		rerun.error instanceof ApiError && rerun.error.message
			? rerun.error.message
			: 'The health checks could not be re-run.'
	);

	const sections = $derived(health.data?.sections ?? []);
	// Per-row probe summaries: the flattened access-surface payloads decode
	// once per render; sections without probe payloads carry `undefined`.
	const sectionRows = $derived(
		sections.map((section) => ({
			section,
			ws: websocketProbeSummary(section),
			au: accessUrlProbeSummary(section),
		}))
	);
	const apiError = $derived(health.error instanceof ApiError ? health.error : undefined);
	const requestId = $derived(apiError?.requestId);

	const allowed = $derived(canManage.data?.allowed ?? false);
	const dismissed = $derived(settings.data?.dismissed_sections ?? []);
	// Every reported section is mutable, plus any persisted mute whose
	// section is absent from the current report (it must stay unmutable).
	const muteRows = $derived(
		sections.length > 0
			? [
					...sections.map((section) => section.section),
					...dismissed.filter(
						(section) => !sections.some((reported) => reported.section === section)
					),
				]
			: dismissed
	);

	const saveState = $derived(
		mute.isPending ? 'saving' : mute.isError ? 'error' : mute.isSuccess ? 'saved' : 'idle'
	);
	const muteError = $derived(
		mute.error instanceof ApiError && mute.error.message
			? mute.error.message
			: 'Could not update the health mute settings.'
	);
	const settingsError = $derived(
		settings.error instanceof ApiError && settings.error.message
			? settings.error.message
			: 'The health mute settings could not be read.'
	);

	function toggleMute(section: HealthSection): void {
		if (mute.isPending || !allowed) return;
		const next: HealthSettings = {
			dismissed_sections: dismissed.includes(section)
				? dismissed.filter((candidate) => candidate !== section)
				: [...dismissed, section],
		};
		mute.mutate(next, {
			onSuccess: () => {
				// The mute list itself, and the report whose sections now
				// carry (or lost) the Dismissed mark.
				void queryClient.invalidateQueries({ queryKey: metaKeys.healthSettings() });
				void queryClient.invalidateQueries({ queryKey: metaKeys.health() });
			},
		});
	}

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';

	function severityClass(severity: HealthSeverity): string {
		if (severity === 'ok') return 'text-[var(--ld-success)]';
		if (severity === 'warning') return 'text-[var(--ld-warning)]';
		return 'text-[var(--ld-danger)]';
	}
</script>

<div class="mb-6 flex flex-wrap items-start justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">System health</h1>
		<p class="text-content-muted text-sm">Control-plane checks and active warnings</p>
	</div>
	<Button variant="outline" loading={health.isFetching} onclick={() => void health.refetch()}>
		Refresh
	</Button>
	<Button variant="outline" loading={rerun.isPending} onclick={() => void rerun.mutate()}>
		Re-run checks
	</Button>
</div>

{#if health.data}
	{@const report = health.data}
	<div
		class="border-line bg-surface mb-5 flex flex-wrap items-center justify-between gap-4 rounded-lg border p-4"
	>
		<span class="text-content text-sm font-medium">Overall status</span>
		<span class="text-content-muted text-xs">
			Reported {report.time} by server {report.server_version}
		</span>
		<span class={severityClass(report.severity)} role="status">{report.severity}</span>
	</div>
	{#if rerun.isPending}
		<p class="text-content-muted -mt-3 mb-4 text-sm" role="status">
			Re-running health checks (this dials the access URL)…
		</p>
	{:else if rerun.isError}
		<p class="-mt-3 mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Re-run failed: {rerunError}
		</p>
	{:else if rerun.isSuccess}
		<p class="-mt-3 mb-4 text-sm text-[var(--ld-success)]" role="status">
			Check results refreshed.
		</p>
	{/if}
	{#if health.isError}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {health.error?.message ?? 'Could not refresh health.'}
			{#if requestId}
				<span class="font-code block text-xs">Request ID: {requestId}</span>
			{/if}
		</p>
	{/if}
	{#if sections.length > 0}
		<Table>
			<caption class="sr-only">System health sections</caption>
			<thead>
				<tr>
					<th class={thClass}>Section</th>
					<th class={thClass}>Severity</th>
					<th class={thClass}>Details</th>
				</tr>
			</thead>
			<tbody>
				{#each sectionRows as row (row.section.section)}
					<tr>
						<td class={`${tdClass} font-medium`}>{row.section.section}</td>
						<td class={`${tdClass} ${severityClass(row.section.severity)}`}>
							{row.section.severity}
						</td>
						<td class={tdClass}>
							{#if row.section.error}
								<span class="text-[var(--ld-danger)]">{row.section.error}</span>
							{:else if row.section.warnings.length > 0}
								<ul class="space-y-1">
									{#each row.section.warnings as warning (warning.code)}
										<li class="text-sm">
											<span class="font-code text-content-muted mr-2 text-xs">
												{warning.code}
											</span>
											{warning.message}
										</li>
									{/each}
								</ul>
							{:else}
								<span class="text-[var(--ld-success)]">OK</span>
							{/if}
							{#if row.ws}
								<dl
									class="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-xs"
									aria-label="WebSocket echo probe result"
								>
									<dt class="text-content-muted">Echo rounds</dt>
									<dd class="text-content">
										{row.ws.roundsCompleted}/{row.ws.roundsPlanned}
									</dd>
									{#if row.ws.roundRttMs.length > 0}
										<dt class="text-content-muted">Round RTT (ms)</dt>
										<dd class="font-code text-content">{row.ws.roundRttMs.join(' · ')}</dd>
									{/if}
									<dt class="text-content-muted">Dial</dt>
									<dd class="text-content">
										{row.ws.reachable ? 'connected' : 'unreachable'}{#if row.ws.upgraded}, upgraded{/if}
									</dd>
									{#if row.ws.failure}
										<dt class="text-content-muted">Failure</dt>
										<dd class="text-content">
											<span class="font-code mr-2">{row.ws.failure.code}</span>{row.ws.failure
												.stage}{#if row.ws.failure.detail}
												— {row.ws.failure.detail}{/if}
										</dd>
									{/if}
								</dl>
							{/if}
							{#if row.au}
								<dl
									class="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-xs"
									aria-label="Access URL probe result"
								>
									<dt class="text-content-muted">/healthz status</dt>
									<dd class="font-code text-content">{row.au.status ?? '—'}</dd>
									<dt class="text-content-muted">Latency</dt>
									<dd class="text-content">
										{row.au.latencyMs !== null ? `${row.au.latencyMs} ms` : '—'}
									</dd>
									<dt class="text-content-muted">Body</dt>
									<dd class="text-content">
										{row.au.bodyBytes !== null
											? `${row.au.bodyBytes} B${row.au.bodyTruncated ? ' (truncated)' : ''}`
											: '—'}
									</dd>
									{#if row.au.failure}
										<dt class="text-content-muted">Failure</dt>
										<dd class="text-content">
											<span class="font-code mr-2">{row.au.failure.code}</span>{row.au.failure
												.stage}{#if row.au.failure.detail}
												— {row.au.failure.detail}{/if}
										</dd>
									{/if}
								</dl>
							{/if}
							{#if row.section.dismissed}
								<span class="text-content-muted mt-2 block text-xs">Dismissed</span>
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</Table>
		<p class="text-content-faint mt-3 text-xs">
			Codes are the server's stable health identifiers and are shown exactly as delivered. The
			WebSocket and access-URL rows summarize their active probe results; other sections' detail
			payloads are intentionally not rendered.
		</p>
	{:else}
		<EmptyState
			title="No health sections"
			description="The health report completed without any section results."
		/>
	{/if}
	<div class="border-line bg-surface mt-5 rounded-lg border p-4">
		<h2 class="text-content text-sm font-medium">Warning mute controls</h2>
		<p class="text-content-muted mt-0.5 text-xs">
			Muting a section hides its warnings behind a Dismissed mark on this page. Checks keep running;
			unmuting restores the warnings without a rebuild.
		</p>

		{#if settings.isPending}
			<p class="text-content-muted mt-3 text-sm" role="status">Loading mute settings…</p>
		{:else if settings.isError}
			<div class="mt-3" role="alert">
				<p class="text-sm text-[var(--ld-danger)]">{settingsError}</p>
				<Button class="mt-2" variant="outline" onclick={() => void settings.refetch()}>
					Try again
				</Button>
			</div>
		{:else if muteRows.length > 0}
			<ul class="mt-3 flex flex-col gap-2">
				{#each muteRows as section (section)}
					{@const muted = dismissed.includes(section)}
					<li class="flex items-center justify-between gap-4">
						<span class="text-content text-sm">
							{section}
							{#if muted}
								<span class="text-content-muted text-xs">(muted)</span>
							{/if}
						</span>
						<button
							type="button"
							role="switch"
							aria-checked={muted}
							aria-label="Mute {section} health warnings"
							class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none disabled:opacity-50 {muted
								? 'bg-[var(--ld-accent-500)]'
								: 'bg-[var(--ld-border)]'}"
							disabled={!allowed || mute.isPending}
							onclick={() => toggleMute(section)}
						>
							<span
								class="inline-block size-4 transform rounded-full bg-[var(--ld-surface)] transition-transform {muted
									? 'translate-x-6'
									: 'translate-x-1'}"
								aria-hidden="true"
							></span>
						</button>
					</li>
				{/each}
			</ul>
			{#if !allowed}
				<p class="text-content-muted mt-3 text-xs">
					Mute changes require the deployment update permission; the switches are read-only for you.
				</p>
			{/if}
			{#if saveState === 'saving'}
				<p class="text-content-muted mt-3 text-sm" role="status">Saving mute settings…</p>
			{:else if saveState === 'saved'}
				<p class="mt-3 text-sm text-[var(--ld-success)]" role="status">Mute settings saved.</p>
			{:else if saveState === 'error'}
				<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
					Save failed: {muteError}
				</p>
			{/if}
		{:else}
			<p class="text-content-muted mt-3 text-xs">
				Nothing to mute yet: the report has no sections and no mutes are stored.
			</p>
		{/if}
	</div>
	<div class="border-line bg-surface mt-5 rounded-lg border p-4">
		<h2 class="text-content text-sm font-medium">Runtime profiling</h2>
		<p class="text-content-muted mt-0.5 text-xs">
			Operators with the deployment read permission can inspect the allow-listed runtime profiles
			(cpu, wall, heap, alloc) and their server-side duration and size limits through the
			<a
				class="text-[var(--ld-accent-500)] underline"
				href="/api/v1/debug/profile"
				rel="noreferrer"
				>profile catalog endpoint</a
			>. Collections run through the CLI —
			<code class="font-code text-content text-xs">libredev debug profile --list</code> lists the
			profiles, and
			<code class="font-code text-content text-xs">libredev debug profile cpu</code> downloads an
			archive — each one needs the deployment update permission, runs one at a time, and is
			bounded by the limits in the catalog.
		</p>
	</div>
{:else if health.isPending}
	<p class="text-content-muted text-sm" role="status">Loading system health…</p>
{:else if health.isError}
	<EmptyState
		title="Health report unavailable"
		description={health.error?.message ?? 'Could not load system health.'}
	>
		{#if requestId}
			<p class="font-code text-content-muted text-xs">Request ID: {requestId}</p>
		{/if}
		<Button variant="outline" onclick={() => void health.refetch()}>Try again</Button>
	</EmptyState>
{:else}
	<EmptyState title="No health report" description="The health endpoint returned no report." />
{/if}
