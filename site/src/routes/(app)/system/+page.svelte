<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	import Card from '$lib/components/ui/card.svelte';
	import Table from '$lib/components/ui/table.svelte';
	import DeploymentQuietHours from '$lib/components/deployment-quiet-hours.svelte';
	import {
		buildInfoQueryOptions,
		deploymentConfigQueryOptions,
		healthQueryOptions,
	} from '$lib/api/queries/meta';
	import { ApiError } from '$lib/api/client';
	import type { HealthSeverity, LocalBuildInfo } from '$lib/api/types.gen';
	import { deploymentOptionDisplay } from '$lib/system';

	// The root layout hydrates the same `GET /buildinfo` payload, so first
	// paint does not waterfall on this query (spec 12 bootstrap blob).
	const buildFromData = $derived(
		($page.data as { buildInfo?: LocalBuildInfo | null }).buildInfo ?? undefined
	);
	const buildInfo = createQuery(() => buildInfoQueryOptions());
	const health = createQuery(() => healthQueryOptions());
	const deploymentConfig = createQuery(() => deploymentConfigQueryOptions());

	let optionFilter = $state('');

	const info = $derived(buildInfo.data ?? buildFromData);
	const report = $derived(health.data);
	const sections = $derived(report?.sections ?? []);
	const options = $derived(deploymentConfig.data?.options ?? []);
	const filteredOptions = $derived(
		options.filter((option) =>
			`${option.name} ${option.description}`.toLowerCase().includes(optionFilter.toLowerCase())
		)
	);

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
					href={resolve('/system/health')}
				>
					Full health report
				</a>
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
	<DeploymentQuietHours />
</div>

<Card class="mt-6 p-5">
	<div class="flex flex-wrap items-start justify-between gap-3">
		<div>
			<h2 class="text-content text-sm font-semibold">Deployment configuration</h2>
			<p class="text-content-muted mt-1 text-xs">
				Read-only resolved values and option metadata. Sensitive values are never returned.
			</p>
		</div>
		{#if deploymentConfig.data}
			<span class="text-content-faint text-xs">{options.length} options</span>
		{/if}
	</div>

	{#if deploymentConfig.data}
		<div class="mt-4">
			<label class="text-content-muted mb-1 block text-xs" for="deployment-option-filter">
				Filter options
			</label>
			<input
				id="deployment-option-filter"
				bind:value={optionFilter}
				class="border-line bg-canvas text-content placeholder:text-content-faint w-full max-w-sm rounded-md border px-3 py-2 text-sm"
				placeholder="Filter by name or description"
				type="search"
			/>
		</div>
		{#if filteredOptions.length > 0}
			<Table class="mt-3 border-0">
				<caption class="sr-only">Read-only deployment configuration options</caption>
				<thead>
					<tr>
						<th class={thClass}>Option</th>
						<th class={thClass}>Type</th>
						<th class={thClass}>Value</th>
						<th class={thClass}>Description</th>
					</tr>
				</thead>
				<tbody>
					{#each filteredOptions as option (option.name)}
						<tr>
							<td class={`${tdClass} font-code text-xs`}>{option.name}</td>
							<td class={tdClass}>{option.type}</td>
							<td class={`${tdClass} font-code max-w-md text-xs break-words`}>
								{deploymentOptionDisplay(option)}
							</td>
							<td class={`${tdClass} text-content-muted text-sm`}>{option.description}</td>
						</tr>
					{/each}
				</tbody>
			</Table>
		{:else}
			<p class="text-content-muted mt-3 text-sm">No options match this filter.</p>
		{/if}
	{:else if deploymentConfig.isError}
		<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">
			Deployment configuration unavailable: {deploymentConfig.error?.message ??
				'The request failed.'}
		</p>
	{:else}
		<p class="text-content-muted mt-3 text-sm" role="status">Loading deployment configuration…</p>
	{/if}
</Card>
