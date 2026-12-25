<script lang="ts">
	import { page } from '$app/stores';
	import { ApiError } from '$lib/api/client';
	import {
		authorizeRedirectUrl,
		parseCallbackParams,
		type TemplateVersionExternalAuth,
	} from '$lib/api/external-auth';
	import { templateExternalAuthQueryOptions } from '$lib/api/queries/external-auth';
	import Button from '$lib/components/ui/button.svelte';
	import { reactiveQuery } from '$lib/query.svelte';
	import {
		advanceWorkspaceExternalAuthPoll,
		WORKSPACE_EXTERNAL_AUTH_MAX_POLLS,
		WORKSPACE_EXTERNAL_AUTH_POLL_INTERVAL_MS,
		workspaceExternalAuthContext,
		workspaceExternalAuthReady,
		workspaceExternalAuthReturnPath,
		type WorkspaceExternalAuthPollState,
	} from '$lib/workspace-creation';

	let {
		versionId,
		ownerUsername = '',
		delegating = false,
		readyKey = $bindable(''),
		resolvedKey = $bindable(''),
	}: {
		/** The actual immutable version whose build will be enqueued. */
		versionId: string;
		/** Local reset identity only; never sent to the self-only status API. */
		ownerUsername?: string;
		delegating?: boolean;
		readyKey?: string;
		resolvedKey?: string;
	} = $props();

	const contextKey = $derived(
		workspaceExternalAuthContext(versionId, ownerUsername, delegating)
	);
	const callback = $derived(parseCallbackParams($page.url.searchParams));
	const returnPath = $derived(workspaceExternalAuthReturnPath($page.url));
	let activeContext = $state('');
	let handledCallback = $state('');
	let seenDataUpdatedAt = $state(0);
	let pollState = $state<WorkspaceExternalAuthPollState>({ attempt: 0, active: false });

	// Delegated mode deliberately disables this read. It must neither display
	// the caller's links as the target owner's nor add an owner query parameter.
	const requirements = reactiveQuery(() =>
		templateExternalAuthQueryOptions(
			versionId,
			Boolean(versionId) && !delegating,
			pollState.active ? WORKSPACE_EXTERNAL_AUTH_POLL_INTERVAL_MS : false
		)
	);
	const rows = $derived(requirements.data ?? []);
	const refreshing = $derived(
		Boolean(versionId) && !delegating && requirements.isFetching
	);
	const errorMessage = $derived(
		requirements.error instanceof ApiError && requirements.error.message
			? requirements.error.message
			: 'Could not load Git provider requirements. Retry or review the form before creating.'
	);
	const pollTimedOut = $derived(
		Boolean(contextKey) &&
			!delegating &&
			requirements.isSuccess &&
			!requirements.isFetching &&
			resolvedKey === contextKey &&
			readyKey !== contextKey &&
			pollState.attempt >= WORKSPACE_EXTERNAL_AUTH_MAX_POLLS
	);

	// Version and owner changes immediately invalidate both parent gates. The
	// parents also key this component by contextKey, so no old row can be
	// presented as the new version's resolved status.
	$effect(() => {
		const context = contextKey;
		if (context === activeContext) return;
		activeContext = context;
		seenDataUpdatedAt = 0;
		handledCallback = '';
		pollState = { attempt: 0, active: false };
		readyKey = '';
		resolvedKey = '';
	});

	$effect(() => {
		const context = contextKey;
		if (context !== activeContext) return;
		if (!context || delegating) {
			readyKey = '';
			resolvedKey = '';
			return;
		}
		if (requirements.isPending || requirements.isFetching || requirements.isError) {
			readyKey = '';
			resolvedKey = '';
			return;
		}
		if (!requirements.isSuccess) return;
		const updatedAt = requirements.dataUpdatedAt;
		if (updatedAt === seenDataUpdatedAt) return;
		seenDataUpdatedAt = updatedAt;
		const ready = workspaceExternalAuthReady(requirements.data, false);
		resolvedKey = context;
		readyKey = ready ? context : '';
		pollState = advanceWorkspaceExternalAuthPoll(pollState, ready, false);
	});

	// A full-page OAuth callback returns with only an outcome marker. Refetch
	// the exact version once; an in-flight initial request already satisfies
	// that refetch. Unready results use the bounded polling state above.
	$effect(() => {
		const current = callback;
		const context = contextKey;
		if (!current || !context || delegating) return;
		const key = JSON.stringify([context, current.outcome, current.providerId]);
		if (key === handledCallback) return;
		handledCallback = key;
		readyKey = '';
		resolvedKey = '';
		pollState = { attempt: 0, active: false };
		if (!requirements.isFetching) void requirements.refetch();
	});

	function retryRequirements(): void {
		if (!versionId || delegating) return;
		readyKey = '';
		resolvedKey = '';
		pollState = { attempt: 0, active: false };
		void requirements.refetch();
	}

	function authorizationText(requirement: TemplateVersionExternalAuth): string {
		const action = requirement.validate_error ? 'Reconnect' : 'Connect';
		return `${action} ${requirement.display_name || requirement.id}`;
	}

	function callbackText(outcome: 'linked' | 'denied' | 'error'): string {
		if (outcome === 'linked') return 'Git provider connected. Checking this version again…';
		if (outcome === 'denied') return 'Git provider connection cancelled. No link was changed.';
		return 'The Git provider did not complete the connection. Retry when ready.';
	}
</script>

<!-- eslint-disable svelte/no-navigation-without-resolve -- authorizeRedirectUrl targets the external-auth API, not a SvelteKit page -->
<section
	class="border-line flex flex-col gap-3 rounded-md border p-4 text-sm"
	aria-labelledby="workspace-external-auth-title"
	aria-describedby="workspace-external-auth-description"
	aria-busy={refreshing}
	data-testid="workspace-external-auth-requirements"
>
	<div>
		<h2 id="workspace-external-auth-title" class="text-content font-semibold">
			Git provider requirements
		</h2>
		<p id="workspace-external-auth-description" class="text-content-muted mt-1 text-xs">
			Required providers must be configured and connected before this version can build.
		</p>
	</div>

	{#if delegating}
		<p
			class="text-content-muted bg-surface-muted rounded-md p-3 text-xs"
			data-testid="workspace-external-auth-delegated"
		>
			Creating for <strong>@{ownerUsername || 'the selected owner'}</strong> uses that owner's Git
			credentials, not yours. The target owner must connect every required provider in their own
			session. This form cannot view or verify another user's connections; manual submission stays
			server-checked, and automatic confirmation remains unavailable.
		</p>
	{:else if !versionId}
		<p class="text-content-muted text-xs" role="status">
			Select a published template version to check its Git provider requirements.
		</p>
	{:else if requirements.isPending && !requirements.data}
		<p
			class="text-content-muted text-xs"
			role="status"
			data-testid="workspace-external-auth-loading"
		>
			Loading Git provider requirements…
		</p>
	{:else if requirements.isError}
		<div
			class="flex flex-wrap items-center justify-between gap-3 text-[var(--ld-danger)]"
			role="alert"
			data-testid="workspace-external-auth-error"
		>
			<p class="text-xs">{errorMessage}</p>
			<Button type="button" variant="outline" size="sm" onclick={retryRequirements}>
				Retry
			</Button>
		</div>
	{:else}
		{#if callback}
			<p
				class="text-content-muted text-xs"
				role={callback.outcome === 'error' ? 'alert' : 'status'}
				data-testid="workspace-external-auth-callback"
			>
				{callbackText(callback.outcome)}
			</p>
		{/if}
		{#if refreshing}
			<p class="text-content-muted text-xs" role="status" aria-live="polite">
				Refreshing Git provider requirements…
			</p>
		{/if}

		{#if rows.length === 0 && requirements.isSuccess}
			<p
				class="text-content-muted text-xs"
				role="status"
				data-testid="workspace-external-auth-empty"
			>
				This version declares no external Git provider requirements.
			</p>
		{:else if rows.length > 0}
			<ul class="flex flex-col gap-2" aria-label="Template Git provider requirements">
				{#each rows as requirement (requirement.id)}
					<li
						class="border-line flex flex-wrap items-center justify-between gap-3 rounded-md border p-3"
						data-testid="workspace-external-auth-requirement"
					>
						<div class="min-w-0">
							<p class="text-content font-medium">
								{requirement.display_name || requirement.id}
								<span class="text-content-faint ml-2 text-xs font-normal">
									{requirement.optional ? 'Optional' : 'Required'}
								</span>
								{#if !requirement.optional}
									<span class="text-content-muted ml-2 text-xs font-normal">
										{requirement.configured && requirement.authenticated
											? 'Ready'
											: 'Action required'}
									</span>
								{/if}
							</p>
							{#if !requirement.configured}
								<p class="text-content-muted mt-1 text-xs">
									{requirement.validate_error ||
										'This provider is not configured. Ask an administrator to configure it.'}
								</p>
							{:else if requirement.authenticated}
								<p class="text-content-muted mt-1 text-xs">
									Connected{#if requirement.expires_at}
										; access expires {new Date(requirement.expires_at).toLocaleString()}{/if}.
								</p>
							{:else}
								<p class="text-content-muted mt-1 text-xs">
									{requirement.validate_error || 'Not connected.'}
								</p>
							{/if}
						</div>
						{#if requirement.configured && !requirement.authenticated}
							<a
								class="border-line text-content hover:bg-canvas focus-visible:ring-[var(--ld-focus-ring)] inline-flex h-8 items-center rounded-md border px-3 text-xs font-medium focus-visible:ring-2 focus-visible:outline-none"
								href={authorizeRedirectUrl(requirement.id, returnPath)}
								aria-label={authorizationText(requirement)}
							>
								{authorizationText(requirement)}
							</a>
						{/if}
					</li>
				{/each}
			</ul>
		{/if}

		{#if pollTimedOut}
			<div
				class="text-content-muted flex flex-wrap items-center justify-between gap-3 text-xs"
				role="status"
				data-testid="workspace-external-auth-poll-timeout"
			>
				<p>Automatic status refresh stopped after {WORKSPACE_EXTERNAL_AUTH_MAX_POLLS} checks.</p>
				<Button type="button" variant="outline" size="sm" onclick={retryRequirements}>
					Check again
				</Button>
			</div>
		{/if}
	{/if}
</section>
<!-- eslint-enable svelte/no-navigation-without-resolve -->
