<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import { buildInfoQueryOptions, healthQueryOptions } from '$lib/api/queries/meta';
	import { ApiError } from '$lib/api/client';
	import type { HealthSeverity, LocalBuildInfo } from '$lib/api/types.gen';

	// The root layout hydrates the same `GET /buildinfo` payload, so first
	// paint does not waterfall on this query (spec 12 bootstrap blob).
	const buildFromData = $derived(
		($page.data as { buildInfo?: LocalBuildInfo | null }).buildInfo ?? undefined
	);
	const buildInfo = createQuery(() => buildInfoQueryOptions());
	const health = createQuery(() => healthQueryOptions());

	const info = $derived(buildInfo.data ?? buildFromData);
	const report = $derived(health.data);
	const sections = $derived(report?.sections ?? []);

	function severityClass(severity: HealthSeverity | undefined): string {
		if (severity === 'ok') return 'text-[var(--ld-success)]';
		if (severity === 'warning') return 'text-[var(--ld-warning)]';
		return 'text-[var(--ld-danger)]';
	}

	const healthError = $derived(health.error instanceof ApiError ? health.error : undefined);

	const thClass =
		'border-b border-line px-4 py-2.5 text-left text-xs font-medium uppercase tracking-wide text-content-muted';
	const tdClass = 'border-b border-line px-4 py-2.5';
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">System</h1>
	<p class="text-content-muted text-sm">Deployment build identity and health summary.</p>
</div>

<div class="grid gap-6 lg:grid-cols-2">
	<Card class="p-5">
		<h2 class="text-content text-sm font-semibold">Server build</h2>
		{#if buildInfo.isError && !info}
			<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
				Build info unavailable: {buildInfo.error?.message ?? 'The request failed.'}
			</p>
		{:else}
			<dl class="mt-3 space-y-2 text-sm">
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Version</dt>
					<dd class="font-code text-xs">{info?.version ?? 'n/a'}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Commit</dt>
					<dd class="font-code text-xs">
						{info?.commit ?? 'n/a'}{#if info?.dirty}
							(dirty){/if}
					</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Built</dt>
					<dd class="font-code text-xs">{info?.build_time ?? 'n/a'}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Target</dt>
					<dd class="font-code text-xs">
						{info ? `${info.target_os}/${info.target_arch}` : 'n/a'}
					</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Agent API</dt>
					<dd class="font-code text-xs">{info?.agent_api_version ?? 'n/a'}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Provisioner API</dt>
					<dd class="font-code text-xs">{info?.provisioner_api_version ?? 'n/a'}</dd>
				</div>
				<div class="flex justify-between gap-4">
					<dt class="text-content-muted">Reachable at</dt>
					<dd class="font-code truncate text-xs">{info?.external_url ?? 'n/a'}</dd>
				</div>
			</dl>
			<p class="text-content-faint mt-3 text-xs">
				The build answer is local to the server; this deployment performs no update check and never
				contacts an external version service.
			</p>
		{/if}
	</Card>

	<Card class="p-5">
		<div class="flex items-center justify-between">
			<h2 class="text-content text-sm font-semibold">Health</h2>
			{#if report}
				<span class={severityClass(report.severity)} role="status">{report.severity}</span>
			{/if}
		</div>
		{#if report}
			<p class="text-content-muted mt-1 text-xs">
				Reported {report.time} by server {report.server_version}
			</p>
			{#if sections.length > 0}
				<Table class="mt-3 border-0">
					<caption class="sr-only">Health section summary</caption>
					<thead>
						<tr>
							<th class={thClass}>Section</th>
							<th class={thClass}>Severity</th>
							<th class={thClass}>Result</th>
						</tr>
					</thead>
					<tbody>
						{#each sections as section (section.section)}
							<tr>
								<td class={`${tdClass} text-sm`}>{section.section}</td>
								<td class={`${tdClass} ${severityClass(section.severity)}`}>
									{section.severity}
								</td>
								<td class={tdClass}>
									{#if section.error}
										<span class="text-[var(--ld-danger)]">{section.error}</span>
									{:else if section.warnings.length > 0}
										<ul class="space-y-1">
											{#each section.warnings as warning (warning.code)}
												<li class="text-sm">
													<span class="font-code text-content-muted mr-2 text-xs">
														{warning.code}
													</span>
													{warning.message}
												</li>
											{/each}
										</ul>
									{:else}
										<span class="text-[var(--ld-success)]">ok</span>
									{/if}
								</td>
							</tr>
						{/each}
					</tbody>
				</Table>
				<a
					class="text-action mt-3 inline-block text-sm font-medium"
					href={resolve('/system/health')}>Full health report</a
				>
			{:else}
				<p class="text-content-muted mt-3 text-sm">
					The health report completed without any section results.
				</p>
			{/if}
		{:else if health.isError}
			<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
				Health report unavailable: {healthError?.message ?? 'The request failed.'}
				{#if healthError?.requestId}
					<span class="font-code block text-xs">Request ID: {healthError.requestId}</span>
				{/if}
			</p>
		{:else}
			<p class="text-content-muted mt-3 text-sm" role="status">Loading health report…</p>
		{/if}
	</Card>
</div>

<div class="mt-6">
	<EmptyState
		title="Deployment configuration editing unavailable"
		description="Spec 12 maps the config editor to a deployment-config API that this server does not serve yet. No options are fabricated here; see the System health page for the checks the delivered API reports."
	>
		<a href={resolve('/system/health')}
			><span class="text-sm font-medium">Open system health</span></a
		>
	</EmptyState>
</div>
