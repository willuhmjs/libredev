<script lang="ts">
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import type { HTMLFormAttributes } from 'svelte/elements';
	import { ApiError } from '$lib/api/client';
	import { parseAllowedResources } from '$lib/api/tokens';
	import { createTokenMutationOptions } from '$lib/api/queries/directories';
	import { scopeCatalogQueryOptions } from '$lib/api/queries/auth';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import Input from '$lib/components/ui/input.svelte';
	import ScopePicker from '$lib/components/scope-picker.svelte';
	import { toast } from '$lib/toast';

	type FormSubmitEvent = Parameters<NonNullable<HTMLFormAttributes['onsubmit']>>[0];

	const TOKENS_QUERY_KEY = ['tokens'];

	const mint = createMutation(() => createTokenMutationOptions());
	const catalog = createQuery(() => scopeCatalogQueryOptions());
	const queryClient = useQueryClient();

	let tokenName = $state('');
	let selectedScopes = $state<string[]>(['read']);
	let lifetimeDays = $state('');
	let allowedResources = $state('');
	let createdSecret = $state<string | null>(null);
	let errorMessage = $state<string | null>(null);

	const fullAccessSelected = $derived(selectedScopes.includes('libredev:all'));

	const lifetimeMs = $derived.by(() => {
		const days = Number(lifetimeDays);
		if (!lifetimeDays.trim() || !Number.isFinite(days) || days <= 0) return undefined;
		return Math.round(days * 24 * 60 * 60 * 1000);
	});

	const allowList = $derived(parseAllowedResources(allowedResources));

	async function submit(event: FormSubmitEvent) {
		event.preventDefault();
		if (!tokenName.trim() || mint.isPending) return;
		errorMessage = null;
		try {
			if (selectedScopes.length === 0) {
				errorMessage = 'Select at least one scope.';
				return;
			}
			if (allowList.invalid.length > 0) {
				errorMessage = `Not a resource id: ${allowList.invalid.join(', ')}`;
				return;
			}
			const created = await mint.mutateAsync({
				name: tokenName.trim(),
				scopes: [...selectedScopes],
				...(lifetimeMs ? { lifetime_ms: lifetimeMs } : {}),
				...(allowList.ids.length > 0 ? { allowed_resources: allowList.ids } : {}),
			});
			createdSecret = created.token;
			await queryClient.invalidateQueries({ queryKey: TOKENS_QUERY_KEY });
		} catch (err) {
			if (err instanceof ApiError) {
				const validation = err.validations?.[0];
				errorMessage = validation ? `${err.message}: ${validation.detail}` : err.message;
			} else {
				errorMessage = 'Could not create the token.';
			}
		}
	}

	function backToTokens(): void {
		void goto(resolve('/(app)/@me/settings/tokens'));
	}

	function copySecret(): void {
		if (!createdSecret || !navigator.clipboard) {
			toast.info('Select the token text to copy it manually.');
			return;
		}
		void navigator.clipboard.writeText(createdSecret).then(
			() => toast.success('Token copied'),
			() => toast.info('Select the token text to copy it manually.')
		);
	}
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">Create API token</h1>
	<p class="text-content-muted text-sm">Create a scoped token for the CLI or automation.</p>
</div>

<Card class="max-w-2xl p-5">
	{#if createdSecret}
		<h2 class="text-content text-sm font-semibold">Token created</h2>
		<p class="text-content-muted mt-2 text-sm">
			Copy this token now. It is shown once and cannot be retrieved later.
		</p>
		<div class="mt-3 flex gap-2">
			<input
				class="border-line bg-surface text-content font-code w-full rounded-md border px-3 py-2 text-xs"
				readonly
				value={createdSecret}
				onfocus={(event) => event.currentTarget.select()}
			/>
			<Button variant="outline" onclick={copySecret}>Copy</Button>
		</div>
		<div class="mt-5">
			<Button variant="outline" onclick={backToTokens}>Back to API tokens</Button>
		</div>
	{:else}
		<form class="flex flex-col gap-4" onsubmit={submit}>
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Token name</span>
				<Input placeholder="ci-pipeline" bind:value={tokenName} required autocomplete="off" />
			</label>
			<div class="flex flex-col gap-1.5 text-sm">
				{#if catalog.isPending}
					<p class="text-content-muted text-sm">Loading scopes…</p>
				{:else if catalog.error}
					<p class="text-content-muted text-sm" role="alert">
						The scope catalog could not be loaded, so the scope list is unavailable. Creating still
						sends the read-only default; the server validates every scope name.
					</p>
					<div>
						<Button
							type="button"
							size="sm"
							variant="outline"
							onclick={() => void catalog.refetch()}
						>
							Retry loading scopes
						</Button>
					</div>
				{:else}
					<ScopePicker
						entries={catalog.data}
						selected={selectedScopes}
						onselected={(next) => (selectedScopes = next)}
						idPrefix="token-scope"
						legend="Token scopes"
					/>
				{/if}
				<span class="text-content-faint text-xs" id="token-scope-help">
					Choose one or more canonical scopes; read only permits read actions. The server validates
					every name at creation. Full access grants every action and requires explicit review
					before creation.
				</span>
				{#if fullAccessSelected}
					<p class="text-xs text-[var(--ld-danger)]" id="token-scope-warning" role="alert">
						<strong>Warning: full libredev:all access selected.</strong> This token will grant all actions,
						including changes and deletion. Resource allow-lists restrict resource ids but do not narrow
						these actions.
					</p>
				{/if}
			</div>
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Lifetime in days (optional)</span>
				<Input
					type="number"
					name="lifetime"
					bind:value={lifetimeDays}
					min="1"
					step="1"
					placeholder="7"
					autocomplete="off"
				/>
				<span class="text-content-faint text-xs">
					Shorter than the default when set; the deployment caps the maximum lifetime.
				</span>
			</label>
			<label class="flex flex-col gap-1.5 text-sm">
				<span class="text-content-muted">Allowed resource ids (optional)</span>
				<textarea
					class="border-line bg-surface text-content font-code min-h-24 w-full rounded-md border px-3 py-2 text-xs"
					name="allowed_resources"
					bind:value={allowedResources}
					placeholder="workspace id, one per line"
					autocomplete="off"></textarea>
				<span class="text-content-faint text-xs">
					Resource allow-lists restrict which resource ids the token can reach, but do not narrow
					its actions. Empty inherits this session's resource allow list. A list you provide must
					stay inside it.
				</span>
			</label>
			{#if errorMessage}
				<p class="text-sm text-[var(--ld-danger)]" role="alert">{errorMessage}</p>
			{/if}
			<div class="flex justify-end gap-2">
				<Button type="button" variant="outline" onclick={backToTokens}>Cancel</Button>
				<Button type="submit" loading={mint.isPending} disabled={!tokenName.trim()}>
					Create token
				</Button>
			</div>
		</form>
	{/if}
</Card>
