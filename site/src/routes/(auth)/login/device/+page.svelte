<script lang="ts">
	import { goto } from '$app/navigation';
	import { page } from '$app/stores';
	import {
		beginDeviceLink,
		exchangeDeviceCode,
		nextIntervalSecs,
		pollOutcome,
		type ExternalAuthDevice,
	} from '$lib/api/device-auth';
	import { ApiError } from '$lib/api/client';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';

	type Phase = 'beginning' | 'awaiting' | 'failed';

	let phase = $state<Phase>('beginning');
	let device = $state<ExternalAuthDevice | null>(null);
	let failure = $state('');
	let attempt = $state(0);

	const providerId = $derived($page.url.searchParams.get('provider') ?? '');
	const redirect = $derived(safeRedirect($page.url.searchParams.get('redirect')));

	/** Only local absolute paths ride along; the server re-sanitizes anyway. */
	function safeRedirect(raw: string | null): string | undefined {
		if (!raw || !raw.startsWith('/') || raw.startsWith('//')) return undefined;
		return raw;
	}

	$effect(() => {
		const id = providerId;
		const target = redirect;
		const round = attempt;
		if (!id) {
			phase = 'failed';
			failure = 'This page needs a ?provider=<id> parameter naming the Git provider to link.';
			return;
		}
		let cancelled = false;
		phase = 'beginning';
		device = null;
		failure = '';

		const run = async (): Promise<void> => {
			let flow: ExternalAuthDevice;
			try {
				flow = await beginDeviceLink(id, target);
			} catch (error) {
				if (!cancelled) fail(error, 'The Git provider could not start device linking.');
				return;
			}
			if (cancelled || round !== attempt) return;
			device = flow;
			phase = 'awaiting';
			let interval = Math.max(flow.interval, 1);
			while (!cancelled && round === attempt) {
				await new Promise((resolveDelay) => setTimeout(resolveDelay, interval * 1000));
				if (cancelled || round !== attempt) return;
				try {
					const linked = await exchangeDeviceCode(id, flow.device_code);
					if (cancelled || round !== attempt) return;
					// The server hands back the sanitized return path, carrying
					// the provider id and the linked outcome like the code flow.
					// eslint-disable-next-line svelte/no-navigation-without-resolve -- server-provided runtime path, not a route literal
					await goto(linked.redirect, { replaceState: true, keepFocus: true });
					return;
				} catch (error) {
					const outcome = pollOutcome(error);
					interval = nextIntervalSecs(outcome, interval);
					if (outcome === 'pending' || outcome === 'slow_down') continue;
					if (cancelled || round !== attempt) return;
					fail(
						error,
						outcome === 'expired'
							? 'The one-time code expired before it was approved.'
							: outcome === 'denied'
								? 'The device was denied at the Git provider.'
								: 'The Git provider rejected this device code.'
					);
					return;
				}
			}
		};
		const fail = (error: unknown, fallback: string): void => {
			phase = 'failed';
			failure = error instanceof ApiError && error.message ? error.message : fallback;
		};
		void run();
		return () => {
			cancelled = true;
		};
	});

	const minutesLeft = $derived(device ? Math.max(1, Math.round(device.expires_in / 60)) : 0);
</script>

<Card class="p-6">
	<div class="flex items-center justify-between gap-4">
		<h1 class="text-content text-base font-semibold">Link {providerId || 'a Git provider'}</h1>
		{#if phase === 'awaiting'}
			<span class="border-line text-content-muted rounded-full border px-2 py-0.5 text-xs">
				Waiting for approval
			</span>
		{/if}
	</div>

	{#if phase === 'beginning'}
		<p class="text-content-muted mt-2 text-sm" role="status">Requesting a one-time code…</p>
	{:else if phase === 'awaiting' && device}
		<p class="text-content-muted mt-2 text-sm">
			Enter this one-time code on {providerId} to approve the link. It expires in about
			{minutesLeft} minute{minutesLeft === 1 ? '' : 's'}.
		</p>
		<p
			class="font-code text-content mt-4 rounded-md border border-dashed px-4 py-3 text-center text-2xl tracking-widest"
			data-testid="user-code"
		>
			{device.user_code}
		</p>
		<!-- eslint-disable svelte/no-navigation-without-resolve -- external provider verification page, not a SvelteKit route -->
		<a
			href={device.verification_uri_complete || device.verification_uri}
			target="_blank"
			rel="noopener noreferrer"
			class="text-action mt-4 inline-block text-sm hover:underline"
		>
			Open {device.verification_uri}
		</a>
		<p class="text-content-muted mt-4 text-xs">
			This page checks with the provider every {device.interval} second{device.interval === 1
				? ''
				: 's'}
			and links automatically once you approve.
		</p>
	{:else if phase === 'failed'}
		<p class="text-content mt-2 text-sm" role="alert">{failure}</p>
		<p class="text-content-muted mt-2 text-sm">
			Start again to get a fresh one-time code. Nothing was linked.
		</p>
		<Button class="mt-4" onclick={() => (attempt += 1)}>Try again</Button>
	{/if}
</Card>
