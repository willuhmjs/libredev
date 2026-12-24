<script lang="ts">
	import { page } from '$app/stores';
	import { resolve } from '$app/paths';
	import { createMutation, useQueryClient } from '@tanstack/svelte-query';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import QueryState from '$lib/components/query-state.svelte';
	import { TERMINAL_JOB_STATUSES } from '$lib/api/provisioners';
	import {
		cancelProvisionerJobMutationOptions,
		provisionerJobQueryOptions,
	} from '$lib/api/queries/provisioners';
	import { jobCancelControl } from '$lib/provisioner-state';
	import { reactiveQuery } from '$lib/query.svelte';
	import { formatRelativeTime } from '$lib/time';
	import { errorPresentation } from '$lib/status';

	const id = $derived($page.params.id ?? '');
	const job = reactiveQuery(() => provisionerJobQueryOptions(id));
	const data = $derived(job.data);
	let armed = $state(false);
	const control = $derived(jobCancelControl(data?.status ?? '', TERMINAL_JOB_STATUSES, armed));
	const notFound = $derived(
		data === undefined &&
			job.error instanceof Error &&
			'status' in job.error &&
			job.error.status === 404
	);

	const queryClient = useQueryClient();
	const cancelJob = createMutation(() => ({
		...cancelProvisionerJobMutationOptions(),
		onSuccess: () => {
			armed = false;
			void queryClient.invalidateQueries({ queryKey: ['provisioner-jobs'] });
		},
	}));
	const cancelFailure = $derived(
		cancelJob.error ? errorPresentation(cancelJob.error).description : null
	);
	const failure = $derived(errorPresentation(job.error));

	function timeLabel(value: string | null | undefined): string {
		if (!value) return '—';
		const formatted = formatRelativeTime(value);
		return formatted ? `${formatted.label} (${formatted.datetime})` : value;
	}

	const facts: [string, (job: NonNullable<typeof data>) => string][] = [
		['Job id', (job) => job.id],
		['Organization', (job) => job.organization_id],
		['Initiator', (job) => job.initiator_id],
		['Kind', (job) => job.kind],
		['Status', (job) => job.status],
		[
			'Queue position',
			(job) =>
				job.status === 'pending' ? `${job.queue_position + 1} of ${job.queue_size}` : 'not queued',
		],
		['Available workers', (job) => job.available_worker_ids.join(', ') || 'none online'],
		['Created', (job) => timeLabel(job.created_at)],
		['Started', (job) => timeLabel(job.started_at)],
		['Completed', (job) => timeLabel(job.completed_at)],
		['Canceled', (job) => timeLabel(job.canceled_at)],
		['Logs overflowed', (job) => (job.logs_overflowed ? 'yes' : 'no')],
	];
</script>

<div class="mb-6 flex items-center justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Provisioner job</h1>
		<p class="text-content-muted font-code text-xs">{id}</p>
	</div>
	<a class="text-action text-sm hover:underline" href={resolve('/provisioners/jobs')} hreflang="en">
		Back to jobs
	</a>
</div>

<QueryState
	pending={job.isPending}
	error={job.error}
	hasData={data !== undefined}
	{notFound}
	loadingText="Loading job…"
	loadingVariant="detail"
	onRetry={() => void job.refetch()}
	errorTitle={failure.title}
	errorDescription={failure.description}
	notFoundTitle="Job not found"
	notFoundDescription="This job does not exist, or it belongs to an organization you cannot read."
>
	{#if data}
		{#if data.error}
			<div
				class="mb-4 rounded-md border border-[var(--ld-danger)] p-3 text-sm text-[var(--ld-danger)]"
				role="alert"
			>
				{data.error}{data.error_code ? ` (${data.error_code})` : ''}
			</div>
		{/if}
		{#if cancelFailure}
			<div
				class="mb-4 rounded-md border border-[var(--ld-danger)] p-3 text-sm text-[var(--ld-danger)]"
				role="alert"
				aria-live="polite"
			>
				{cancelFailure}
			</div>
		{/if}
		<Card class="p-5">
			<dl class="grid grid-cols-1 gap-x-8 gap-y-3 text-sm sm:grid-cols-2">
				{#each facts as [label, read] (label)}
					<div class="flex justify-between gap-4">
						<dt class="text-content-muted">{label}</dt>
						<dd class="text-content text-right break-all">{read(data)}</dd>
					</div>
				{/each}
			</dl>
		</Card>
		<div class="mt-5">
			{#if control === 'none'}
				<p class="text-content-muted text-sm">This job is {data.status}; nothing to cancel.</p>
			{:else if control === 'confirm'}
				<div class="flex items-center gap-2">
					<Button
						variant="destructive"
						loading={cancelJob.isPending}
						onclick={() => {
							armed = false;
							cancelJob.mutate(data.id);
						}}
					>
						Confirm cancel
					</Button>
					<Button variant="ghost" onclick={() => (armed = false)}>Keep running</Button>
					<span class="text-content-muted text-xs">
						A claimed job stays <code class="font-code">canceling</code> until its daemon reports terminal
						completion.
					</span>
				</div>
			{:else}
				<Button variant="outline" onclick={() => (armed = true)}>Cancel job</Button>
			{/if}
		</div>
	{/if}
</QueryState>
