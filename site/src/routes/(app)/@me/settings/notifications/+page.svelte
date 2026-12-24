<script lang="ts">
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { onMount } from 'svelte';
	import { page } from '$app/stores';
	import { resolve } from '$app/paths';
	import { ApiError } from '$lib/api/client';
	import {
		sendCustomNotification,
		sendTestNotification,
		updateNotificationPreferences,
		updateNotificationSettings,
		type NotificationTemplate,
	} from '$lib/api/notifications';
	import type { User } from '$lib/api/types.gen';
	import { webpushConfigQueryOptions } from '$lib/api/queries/webpush';
	import {
		currentWebpushSubscription,
		registerWebpushWorker,
		subscribeWebpush,
		testWebpush,
		unsubscribeWebpush,
		webpushSupported,
	} from '$lib/webpush';
	import {
		notificationDispatchMethodsQueryOptions,
		notificationKeys,
		notificationPreferencesQueryOptions,
		notificationSettingsQueryOptions,
		notificationTemplatesQueryOptions,
	} from '$lib/api/queries/notifications';
	import Button from '$lib/components/ui/button.svelte';
	import NotificationEvents from '$lib/components/notification-events.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import {
		NOTIFICATION_EVENT_METHODS,
		canManageNotificationSettings,
		isNotificationDisabled,
		notificationTemplateLabel,
	} from '$lib/notification-settings';
	import { NOTIFICATIONS_HREF } from '$lib/urls';

	const me = $derived($page.data.me as User | null | undefined);
	const canManage = $derived(canManageNotificationSettings(me));
	const preferences = createQuery(() => notificationPreferencesQueryOptions());
	const templates = createQuery(() => notificationTemplatesQueryOptions());
	const settings = createQuery(() => notificationSettingsQueryOptions());
	const dispatchMethods = createQuery(() => notificationDispatchMethodsQueryOptions());
	const webpushConfig = createQuery(() => webpushConfigQueryOptions());
	const queryClient = useQueryClient();

	let preferenceSave = $state<'idle' | 'saving' | 'saved' | 'error'>('idle');
	let preferenceError = $state<string | null>(null);
	let settingsSave = $state<'idle' | 'saving' | 'saved' | 'error'>('idle');
	let settingsError = $state<string | null>(null);
	let testMethod = $state('');
	let customTitle = $state('');
	let customMessage = $state('');
	let troubleshootingSave = $state<'idle' | 'saving' | 'saved' | 'error'>('idle');
	let troubleshootingMessage = $state<string | null>(null);
	let webpushBusy = $state(false);
	let webpushSubscribed = $state(false);
	let webpushSupportedNow = $state(false);
	let webpushMessage = $state<string | null>(null);
	let webpushError = $state<string | null>(null);

	const loading = $derived(
		preferences.isPending || templates.isPending || settings.isPending || webpushConfig.isPending
	);
	const loadError = $derived(
		preferences.error ?? templates.error ?? settings.error ?? webpushConfig.error
	);
	const ready = $derived(
		!loading &&
			!loadError &&
			preferences.data !== undefined &&
			templates.data !== undefined &&
			settings.data !== undefined &&
			webpushConfig.data !== undefined
	);
	const preferenceRows = $derived(
		(templates.data ?? []).map((template) => ({
			template,
			disabled: isNotificationDisabled(preferences.data ?? [], template),
		}))
	);

	function errorMessage(error: unknown, fallback: string): string {
		return error instanceof ApiError && error.message ? error.message : fallback;
	}

	function retryLoading(): void {
		void preferences.refetch();
		void templates.refetch();
		void settings.refetch();
		void webpushConfig.refetch();
	}

	async function refreshWebpush(): Promise<void> {
		webpushSupportedNow = webpushSupported();
		if (!webpushSupportedNow) {
			webpushSubscribed = false;
			return;
		}
		try {
			await registerWebpushWorker();
			webpushSubscribed = Boolean(await currentWebpushSubscription());
		} catch (error) {
			webpushError = errorMessage(error, 'Could not inspect browser push subscriptions.');
		}
	}

	onMount(() => {
		void refreshWebpush();
	});

	async function toggleWebpush(): Promise<void> {
		if (webpushBusy) return;
		webpushBusy = true;
		webpushMessage = null;
		webpushError = null;
		try {
			if (webpushSubscribed) {
				await unsubscribeWebpush();
				webpushSubscribed = false;
				webpushMessage = 'Browser push notifications turned off.';
			} else {
				await subscribeWebpush();
				webpushSubscribed = true;
				webpushMessage = 'Browser push notifications turned on.';
			}
		} catch (error) {
			webpushError = errorMessage(error, 'Could not update browser push notifications.');
		} finally {
			webpushBusy = false;
		}
	}

	async function sendWebpushTest(): Promise<void> {
		if (webpushBusy || !webpushSubscribed) return;
		webpushBusy = true;
		webpushMessage = null;
		webpushError = null;
		try {
			await testWebpush();
			webpushMessage = 'Test push sent to this browser.';
		} catch (error) {
			webpushError = errorMessage(error, 'Could not send the browser test push.');
		} finally {
			webpushBusy = false;
		}
	}

	async function togglePreference(template: NotificationTemplate): Promise<void> {
		if (preferenceSave === 'saving') return;
		const disabled = isNotificationDisabled(preferences.data ?? [], template);
		preferenceSave = 'saving';
		preferenceError = null;
		try {
			const updated = await updateNotificationPreferences('me', {
				[template.id]: !disabled,
			});
			queryClient.setQueryData(notificationKeys.preferences('me'), updated);
			preferenceSave = 'saved';
			await queryClient.invalidateQueries({ queryKey: notificationKeys.preferences('me') });
		} catch (error) {
			preferenceSave = 'error';
			preferenceError = errorMessage(error, 'Could not save notification preferences.');
		}
	}

	async function togglePause(): Promise<void> {
		if (!canManage || settingsSave === 'saving') return;
		const notifierPaused = !(settings.data?.notifier_paused ?? false);
		settingsSave = 'saving';
		settingsError = null;
		try {
			const updated = await updateNotificationSettings({ notifier_paused: notifierPaused });
			queryClient.setQueryData(notificationKeys.settings, updated);
			settingsSave = 'saved';
			await queryClient.invalidateQueries({ queryKey: notificationKeys.settings });
		} catch (error) {
			settingsSave = 'error';
			settingsError = errorMessage(error, 'Could not update deployment notification delivery.');
		}
	}

	async function sendTest(): Promise<void> {
		if (!canManage || troubleshootingSave === 'saving') return;
		troubleshootingSave = 'saving';
		troubleshootingMessage = null;
		try {
			await sendTestNotification(testMethod || undefined);
			troubleshootingSave = 'saved';
			troubleshootingMessage = 'Test notification queued for delivery.';
		} catch (error) {
			troubleshootingSave = 'error';
			troubleshootingMessage = errorMessage(error, 'Could not queue the test notification.');
		}
	}

	async function sendCustom(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (troubleshootingSave === 'saving') return;
		troubleshootingSave = 'saving';
		troubleshootingMessage = null;
		try {
			await sendCustomNotification(customTitle, customMessage);
			customTitle = '';
			customMessage = '';
			troubleshootingSave = 'saved';
			troubleshootingMessage = 'Custom notification queued for delivery.';
		} catch (error) {
			troubleshootingSave = 'error';
			troubleshootingMessage = errorMessage(error, 'Could not queue the custom notification.');
		}
	}
</script>

<div class="mb-6 flex flex-wrap items-start justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">Notifications</h1>
		<p class="text-content-muted mt-1 text-sm">
			Choose which workspace events reach your inbox. Your existing inbox is not deleted when you
			change a preference.
		</p>
	</div>
	<a class="text-action text-sm font-medium" href={resolve(NOTIFICATIONS_HREF)}>Open the inbox</a>
</div>

{#if loading}
	<Card class="p-5">
		<p class="text-content-muted text-sm" role="status">Loading notification preferences…</p>
	</Card>
{:else if loadError}
	<Card class="p-5">
		<h2 class="text-content text-sm font-semibold">Could not load notification settings</h2>
		<p class="text-content-muted mt-2 text-sm" role="alert">
			{errorMessage(loadError, 'Notification settings are unavailable.')}
		</p>
		<Button class="mt-4" variant="outline" onclick={retryLoading}>Try again</Button>
	</Card>
{:else if ready}
	<div class="flex flex-col gap-6">
		<Card class="p-5">
			<div class="flex flex-wrap items-center justify-between gap-4">
				<div>
					<h2 class="text-content text-sm font-semibold">Deployment delivery</h2>
					<p class="text-content-muted mt-1 text-sm">
						{settings.data?.notifier_paused
							? 'Notifications are paused. Queued delivery resumes when an administrator resumes it.'
							: 'Notifications are being delivered according to your preferences.'}
					</p>
				</div>
				{#if canManage}
					<Button
						variant={settings.data?.notifier_paused ? 'default' : 'outline'}
						loading={settingsSave === 'saving'}
						disabled={settingsSave === 'saving'}
						onclick={() => void togglePause()}
					>
						{settings.data?.notifier_paused ? 'Resume notifications' : 'Pause notifications'}
					</Button>
				{:else}
					<p class="text-content-faint text-xs">
						Only deployment administrators can pause delivery.
					</p>
				{/if}
			</div>
			{#if settingsSave === 'saved'}
				<p class="mt-3 text-sm text-[var(--ld-success)]" role="status">
					{settings.data?.notifier_paused
						? 'Deployment notifications paused.'
						: 'Deployment notifications resumed.'}
				</p>
			{:else if settingsSave === 'error'}
				<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{settingsError}</p>
			{/if}
		</Card>

		<section aria-labelledby="notification-events-heading">
			<div class="mb-3">
				<h2 id="notification-events-heading" class="text-content text-sm font-semibold">
					Event routing
				</h2>
				<p class="text-content-muted mt-1 text-sm">
					Choose where each notification event is delivered. Changes apply to future events;
					existing messages keep their original route.
				</p>
			</div>
			<NotificationEvents
				templates={templates.data ?? []}
				availableMethods={NOTIFICATION_EVENT_METHODS}
				configuredMethods={dispatchMethods.data?.available}
				defaultMethod={dispatchMethods.data?.default ?? 'inbox'}
				canEdit={canManage}
			/>
			{#if !canManage}
				<p class="text-content-faint mt-3 text-xs">
					Only deployment administrators can change event routing.
				</p>
			{/if}
		</section>

		<Card class="p-5">
			<div class="flex flex-wrap items-center justify-between gap-4">
				<div>
					<h2 class="text-content text-sm font-semibold">Browser push</h2>
					<p class="text-content-muted mt-1 text-sm">
						Receive workspace notifications in this browser, even when the dashboard is closed.
					</p>
				</div>
				{#if webpushConfig.data?.enabled && webpushSupportedNow}
					<div class="flex flex-wrap items-center gap-2">
						<span class="text-content-muted text-xs" role="status">
							{webpushSubscribed ? 'Subscribed on this browser' : 'Not subscribed'}
						</span>
						<Button
							variant={webpushSubscribed ? 'outline' : 'default'}
							loading={webpushBusy}
							disabled={webpushBusy}
							onclick={() => void toggleWebpush()}
						>
							{webpushSubscribed ? 'Turn off push' : 'Turn on push'}
						</Button>
						{#if webpushSubscribed}
							<Button
								variant="outline"
								loading={webpushBusy}
								disabled={webpushBusy}
								onclick={() => void sendWebpushTest()}
							>
								Send test
							</Button>
						{/if}
					</div>
				{:else}
					<p class="text-content-faint text-xs">
						{webpushConfig.data?.enabled
							? 'This browser does not support Web Push.'
							: 'Web Push is not configured for this deployment.'}
					</p>
				{/if}
			</div>
			{#if webpushMessage}
				<p class="mt-3 text-sm text-[var(--ld-success)]" role="status">{webpushMessage}</p>
			{:else if webpushError}
				<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{webpushError}</p>
			{/if}
		</Card>

		<section aria-labelledby="template-preferences-heading">
			<div class="mb-3">
				<h2 id="template-preferences-heading" class="text-content text-sm font-semibold">
					Notification templates
				</h2>
				<p class="text-content-muted mt-1 text-sm">
					Turn an event off for your account, or turn it back on. Defaults are shown when no
					override is saved.
				</p>
			</div>
			{#if preferenceRows.length === 0}
				<Card class="p-5">
					<p class="text-content-muted text-sm">No notification templates are configured.</p>
				</Card>
			{:else}
				<div class="divide-line overflow-hidden rounded-lg border">
					{#each preferenceRows as row (row.template.id)}
						<div class="bg-surface flex items-center justify-between gap-4 px-4 py-3">
							<div class="min-w-0">
								<p class="text-content text-sm font-medium">
									{notificationTemplateLabel(row.template.name)}
								</p>
								<p class="text-content-muted mt-0.5 text-xs">
									{row.template.group_name} · {row.template.enabled_by_default
										? 'On by default'
										: 'Off by default'} · {row.template.methods.join(', ') || 'inbox'}
								</p>
							</div>
							<button
								type="button"
								role="switch"
								aria-checked={!row.disabled}
								aria-label={`${notificationTemplateLabel(row.template.name)} notifications`}
								class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none disabled:opacity-50 {row.disabled
									? 'bg-[var(--ld-border)]'
									: 'bg-[var(--ld-accent-500)]'}"
								disabled={preferenceSave === 'saving'}
								onclick={() => void togglePreference(row.template)}
							>
								<span
									class="inline-block size-4 transform rounded-full bg-[var(--ld-surface)] transition-transform {row.disabled
										? 'translate-x-1'
										: 'translate-x-6'}"
									aria-hidden="true"
								></span>
							</button>
						</div>
					{/each}
				</div>
			{/if}
			{#if preferenceSave === 'saved'}
				<p class="mt-3 text-sm text-[var(--ld-success)]" role="status">
					Notification preferences saved.
				</p>
			{:else if preferenceSave === 'error'}
				<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{preferenceError}</p>
			{/if}
		</section>

		<section aria-labelledby="notification-troubleshooting-heading" class="flex flex-col gap-4">
			<div>
				<h2 id="notification-troubleshooting-heading" class="text-content text-sm font-semibold">
					Troubleshooting
				</h2>
				<p class="text-content-muted mt-1 text-sm">
					Queue a test or custom notification to check delivery. Success means queued, not
					delivered.
				</p>
			</div>
			{#if dispatchMethods.isPending}
				<p class="text-content-muted text-sm" role="status">Loading delivery methods…</p>
			{:else if dispatchMethods.error}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">
					{errorMessage(dispatchMethods.error, 'Could not load delivery methods.')}
				</p>
				<Button variant="outline" onclick={() => void dispatchMethods.refetch()}>Try again</Button>
			{:else}
				<p class="text-content-muted text-sm">
					Default method: <strong>{dispatchMethods.data?.default ?? 'inbox'}</strong>.
					{dispatchMethods.data?.available.length
						? ` External methods: ${dispatchMethods.data.available.join(', ')}.`
						: ' Only the inbox transport is configured.'}
				</p>
				{#if canManage}
					<div class="flex flex-wrap items-end gap-3">
						<label class="text-content-muted text-sm">
							Test method
							<select
								bind:value={testMethod}
								class="border-line bg-surface text-content mt-1 block h-9 rounded-md border px-3 text-sm"
							>
								<option value="">Deployment default</option>
								<option value="inbox">Inbox</option>
								{#each dispatchMethods.data?.available ?? [] as method (method)}
									<option value={method}>{method}</option>
								{/each}
							</select>
						</label>
						<Button
							variant="outline"
							loading={troubleshootingSave === 'saving'}
							disabled={troubleshootingSave === 'saving'}
							onclick={() => void sendTest()}
						>
							Send test
						</Button>
					</div>
				{:else}
					<p class="text-content-faint text-xs">Only deployment administrators can send tests.</p>
				{/if}
				<form class="flex flex-col gap-3" onsubmit={sendCustom}>
					<label class="text-content-muted text-sm">
						Custom title
						<Input bind:value={customTitle} required maxlength={120} class="mt-1" />
					</label>
					<label class="text-content-muted text-sm">
						Custom message
						<Input bind:value={customMessage} required maxlength={2000} class="mt-1" />
					</label>
					<div>
						<Button
							type="submit"
							loading={troubleshootingSave === 'saving'}
							disabled={troubleshootingSave === 'saving'}
						>
							Queue custom notification
						</Button>
					</div>
				</form>
			{/if}
			{#if troubleshootingSave === 'saved'}
				<p class="text-sm text-[var(--ld-success)]" role="status">{troubleshootingMessage}</p>
			{:else if troubleshootingSave === 'error'}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">{troubleshootingMessage}</p>
			{/if}
		</section>
	</div>
{/if}
