<script lang="ts">
	import { onDestroy } from 'svelte';
	import NetworkSessionLogView from '$lib/components/network-session-log-view.svelte';
	import {
		fetchNetworkSessionLogs,
		getNetworkSession,
		SESSION_LOG_PAGE_SIZE,
		type NetworkSessionDetail,
	} from '$lib/api/firewall-sessions';
	import {
		applyFailure,
		applyPage,
		beginLoad,
		initialTimeline,
		resetTimeline,
		type TimelineState,
	} from '$lib/firewall-timeline';

	interface Props {
		organizationId: string;
		sessionId: string;
		onclose?: () => void;
	}

	let { organizationId, sessionId, onclose }: Props = $props();
	let detail = $state<NetworkSessionDetail | null>(null);
	let detailError = $state<Error | null>(null);
	let detailPending = $state(true);
	let logs = $state<TimelineState>(initialTimeline());
	// A plain generation counter prevents a slow response for a previously
	// selected session from overwriting the current drill-down.
	let requestGeneration = 0;

	onDestroy(() => {
		requestGeneration += 1;
	});

	$effect(() => {
		const organization = organizationId;
		const session = sessionId;
		if (!organization || !session) return;
		// Match the timeline route's effect discipline: state writes happen off
		// the effect's synchronous path and cannot re-trigger the subscription.
		queueMicrotask(() => void open(organization, session));
	});

	async function open(organization: string, session: string): Promise<void> {
		const generation = ++requestGeneration;
		detail = null;
		detailError = null;
		detailPending = true;
		logs = beginLoad(resetTimeline());
		const [detailResult, logResult] = await Promise.allSettled([
			getNetworkSession(organization, session),
			fetchNetworkSessionLogs(organization, session, { limit: SESSION_LOG_PAGE_SIZE }),
		]);
		if (generation !== requestGeneration) return;

		if (detailResult.status === 'fulfilled') {
			detail = detailResult.value;
		} else {
			detailError = asError(detailResult.reason);
		}
		detailPending = false;
		if (logResult.status === 'fulfilled') {
			logs = applyPage(logs, logResult.value, SESSION_LOG_PAGE_SIZE);
		} else {
			logs = applyFailure(logs, asError(logResult.reason));
		}
	}

	async function loadMore(): Promise<void> {
		if (logs.loading || !logs.hasMore || logs.truncated) return;
		const generation = requestGeneration;
		const after = logs.cursor;
		logs = beginLoad(logs);
		try {
			const page = await fetchNetworkSessionLogs(organizationId, sessionId, {
				after,
				limit: SESSION_LOG_PAGE_SIZE,
			});
			if (generation !== requestGeneration) return;
			logs = applyPage(logs, page, SESSION_LOG_PAGE_SIZE);
		} catch (error) {
			if (generation !== requestGeneration) return;
			logs = applyFailure(logs, asError(error));
		}
	}

	function asError(value: unknown): Error {
		return value instanceof Error ? value : new Error(String(value));
	}
</script>

<NetworkSessionLogView
	{sessionId}
	session={detail}
	rows={logs.rows}
	pending={detailPending || logs.pending}
	loading={logs.loading}
	error={logs.error}
	{detailError}
	hasMore={logs.hasMore}
	{onclose}
	onloadmore={() => void loadMore()}
	onretry={() => void open(organizationId, sessionId)}
/>
