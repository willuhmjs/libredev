<script lang="ts">
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Skeleton from '$lib/components/ui/skeleton.svelte';
	import { ApiError } from '$lib/api/client';
	import { updateOAuth2ProviderSettings, type OAuth2ProviderSettings } from '$lib/api/oauth2';
	import { oauth2Keys, oauth2SettingsQueryOptions } from '$lib/api/queries/oauth2';
	import { authorizationCheckQueryOptions } from '$lib/api/queries/auth';

	const queryClient = useQueryClient();
	const settings = createQuery(() => oauth2SettingsQueryOptions());
	// Writes need the site-scoped deployment update grant; the server is the
	// authority and a stale allow still lands as a clean 403.
	const canManage = createQuery(() =>
		authorizationCheckQueryOptions({ action: 'update', resource: 'deployment' })
	);

	let save = $state<'idle' | 'saving' | 'saved' | 'error'>('idle');
	let saveError = $state<string | null>(null);

	const current = $derived(settings.data);
	const allowed = $derived(canManage.data?.allowed ?? false);

	async function toggle(key: keyof OAuth2ProviderSettings): Promise<void> {
		if (!current || save === 'saving') return;
		const next: OAuth2ProviderSettings = {
			enable: current.enable,
			allow_dynamic_registration: current.allow_dynamic_registration,
			[key]: !current[key],
		};
		save = 'saving';
		saveError = null;
		try {
			await updateOAuth2ProviderSettings(next);
			await queryClient.invalidateQueries({ queryKey: oauth2Keys.settings });
			save = 'saved';
		} catch (error) {
			save = 'error';
			saveError =
				error instanceof ApiError && error.message
					? error.message
					: 'Could not update the OAuth2 provider settings.';
		}
	}
</script>

<div class="mx-auto flex w-full max-w-3xl flex-col gap-6 p-4 sm:p-6">
	<div>
		<h1 class="text-content text-xl font-semibold">OAuth2 provider</h1>
		<p class="text-content-muted mt-1 text-sm">
			Deployment switches for the built-in OAuth2 authorization server. Both start off; a disabled
			provider answers `404` on every `/oauth2` route, so this page is the only way in.
		</p>
	</div>

	{#if settings.isPending}
		<Card class="p-5">
			<Skeleton class="h-4 w-48" />
			<Skeleton class="mt-3 h-3 w-72" />
		</Card>
	{:else if settings.error}
		<Card class="p-5">
			<h2 class="text-content text-sm font-semibold">Settings unavailable</h2>
			<p class="text-content-muted mt-1 text-sm">
				{settings.error instanceof ApiError && settings.error.message
					? settings.error.message
					: 'The provider settings could not be read.'}
			</p>
			<Button class="mt-4" variant="outline" onclick={() => void settings.refetch()}>
				Try again
			</Button>
		</Card>
	{:else if current}
		<Card class="p-5">
			<div class="flex flex-col gap-5">
				<div class="flex items-start justify-between gap-4">
					<div class="min-w-0">
						<p class="text-content text-sm font-medium">Enable OAuth2 provider</p>
						<p class="text-content-muted mt-0.5 text-xs">
							{current.enable
								? 'The provider answers on /oauth2, /api/v1/oauth2, and its discovery document.'
								: 'The provider is hidden: every protocol, management, and discovery route answers 404.'}
						</p>
					</div>
					<button
						type="button"
						role="switch"
						aria-checked={current.enable}
						aria-label="Enable OAuth2 provider"
						class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none disabled:opacity-50 {current.enable
							? 'bg-[var(--ld-accent-500)]'
							: 'bg-[var(--ld-border)]'}"
						disabled={!allowed || save === 'saving'}
						onclick={() => void toggle('enable')}
					>
						<span
							class="inline-block size-4 transform rounded-full bg-[var(--ld-surface)] transition-transform {current.enable
								? 'translate-x-6'
								: 'translate-x-1'}"
							aria-hidden="true"
						></span>
					</button>
				</div>
				<div class="flex items-start justify-between gap-4">
					<div class="min-w-0">
						<p class="text-content text-sm font-medium">Allow dynamic client registration</p>
						<p class="text-content-muted mt-0.5 text-xs">
							{current.allow_dynamic_registration
								? 'Anonymous clients may register through POST /oauth2/register and discovery advertises it.'
								: 'New registrations are refused and discovery omits the endpoint; existing clients keep exchanging tokens.'}
						</p>
					</div>
					<button
						type="button"
						role="switch"
						aria-checked={current.allow_dynamic_registration}
						aria-label="Allow dynamic client registration"
						class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors focus-visible:ring-2 focus-visible:ring-[var(--ld-focus-ring)] focus-visible:outline-none disabled:opacity-50 {current.allow_dynamic_registration
							? 'bg-[var(--ld-accent-500)]'
							: 'bg-[var(--ld-border)]'}"
						disabled={!allowed || save === 'saving' || !current.enable}
						onclick={() => void toggle('allow_dynamic_registration')}
					>
						<span
							class="inline-block size-4 transform rounded-full bg-[var(--ld-surface)] transition-transform {current.allow_dynamic_registration
								? 'translate-x-6'
								: 'translate-x-1'}"
							aria-hidden="true"
						></span>
					</button>
				</div>
				{#if save === 'error' && saveError}
					<p class="text-danger text-xs" role="alert">{saveError}</p>
				{:else if save === 'saved'}
					<p class="text-content-faint text-xs" role="status">Saved.</p>
				{/if}
				{#if !allowed}
					<p class="text-content-faint text-xs">
						Only deployment administrators can change these switches.
					</p>
				{:else if current.enable && !current.allow_dynamic_registration}
					<p class="text-content-faint text-xs">
						Registration is off while the provider is on: the endpoint answers 403 and clients must
						be created through the management API.
					</p>
				{/if}
			</div>
		</Card>
	{/if}
</div>
