<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import { healthQueryOptions } from '$lib/api/queries/meta';
	import type { HealthSeverity } from '$lib/api/types.gen';
	import Button from '$lib/components/ui/button.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import Table from '$lib/components/ui/table.svelte';

	const health = createQuery(healthQueryOptions());
	const sections = $derived($health.data?.sections ?? []);
	const apiError = $derived($health.error instanceof ApiError ? $health.error : undefined);
	const requestId = $derived(apiError?.requestId);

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
	<Button variant="outline" loading={$health.isFetching} onclick={() => void $health.refetch()}
		>Refresh</Button
	>
</div>

{#if $health.data}
	{@const report = $health.data}
	<div
		class="border-line bg-surface mb-5 flex flex-wrap items-center justify-between gap-4 rounded-lg border p-4"
	>
		<span class="text-content text-sm font-medium">Overall status</span>
		<span class="text-content-muted text-xs">
			Reported {report.time} by server {report.server_version}
		</span>
		<span class={severityClass(report.severity)} role="status">{report.severity}</span>
	</div>
	{#if $health.isError}
		<p class="mb-4 text-sm text-[var(--ld-danger)]" role="alert">
			Refresh failed: {$health.error?.message ?? 'Could not refresh health.'}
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
				{#each sections as section (section.section)}
					<tr>
						<td class={`${tdClass} font-medium`}>{section.section}</td>
						<td class={`${tdClass} ${severityClass(section.severity)}`}>{section.severity}</td>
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
								<span class="text-[var(--ld-success)]">OK</span>
							{/if}
							{#if section.dismissed}
								<span class="text-content-muted mt-2 block text-xs">Dismissed</span>
							{/if}
						</td>
					</tr>
				{/each}
			</tbody>
		</Table>
		<p class="text-content-faint mt-3 text-xs">
			Codes are the server's stable health identifiers and are shown exactly as delivered. Section
			detail payloads are intentionally not rendered.
		</p>
	{:else}
		<EmptyState
			title="No health sections"
			description="The health report completed without any section results."
		/>
	{/if}
	<div class="mt-5">
		<EmptyState
			title="Health mute controls unavailable"
			description="A health-settings query and mutation factory are required. No warnings have been muted."
		/>
	</div>
{:else if $health.isPending}
	<p class="text-content-muted text-sm" role="status">Loading system health…</p>
{:else if $health.isError}
	<EmptyState
		title="Health report unavailable"
		description={$health.error?.message ?? 'Could not load system health.'}
	>
		{#if requestId}
			<p class="font-code text-content-muted text-xs">Request ID: {requestId}</p>
		{/if}
		<Button variant="outline" onclick={() => void $health.refetch()}>Try again</Button>
	</EmptyState>
{:else}
	<EmptyState title="No health report" description="The health endpoint returned no report." />
{/if}
