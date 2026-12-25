<script lang="ts">
	import { createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import { copyPublicKey, regenerateGitSshKey, type GitSshKey } from '$lib/api/ssh-keys';
	import { currentGitSshKeyQueryOptions, gitSshKeys } from '$lib/api/queries/ssh-keys';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { toast } from '$lib/toast';
	import GitSshKeyRegenerationDialog from './git-ssh-key-regeneration-dialog.svelte';
	import {
		cancelGitSshKeyRegeneration,
		confirmGitSshKeyRegeneration,
		createGitSshKeyRegenerationState,
		escapeGitSshKeyRegeneration,
		openGitSshKeyRegeneration,
		publicGitSshKey,
		type GitSshKeyRegenerationState
	} from './git-ssh-key-regeneration';

	const queryClient = useQueryClient();
	const keyQuery = createQuery(currentGitSshKeyQueryOptions);
	let regeneration = $state<GitSshKeyRegenerationState>(createGitSshKeyRegenerationState());
	let regenerationSuccess = $state('');
	let regenerateTrigger = $state<HTMLSpanElement>();
	let copied = $state(false);

	function errorMessage(error: unknown, fallback: string): string {
		return error instanceof ApiError && error.message ? error.message : fallback;
	}

	function openRegeneration(): void {
		regenerationSuccess = '';
		openGitSshKeyRegeneration(regeneration);
	}

	function cancelRegeneration(): void {
		cancelGitSshKeyRegeneration(regeneration);
	}

	function escapeRegeneration(): void {
		escapeGitSshKeyRegeneration(regeneration);
	}

	async function confirmRegeneration(): Promise<void> {
		const key = await confirmGitSshKeyRegeneration(
			regeneration,
			() => regenerateGitSshKey('me'),
			(error) => errorMessage(error, 'Could not regenerate the Git SSH key.')
		);
		if (!key) {
			if (regeneration.error) toast.error(regeneration.error);
			return;
		}

		const publicKey = publicGitSshKey(key);
		queryClient.setQueryData(gitSshKeys.current(), publicKey);
		copied = false;
		regenerationSuccess =
			'Git SSH key regenerated. Git providers must be updated with the new public key; affected workspaces may need to be rebuilt.';
		toast.success(
			'Git SSH key regenerated',
			'Git providers must be updated with the new public key. Affected workspaces may need to be rebuilt.'
		);
	}

	async function copy(key: GitSshKey): Promise<void> {
		try {
			await copyPublicKey(key.public_key);
			copied = true;
			toast.success('Public key copied');
		} catch (error) {
			toast.error(errorMessage(error, 'Could not copy the public key.'));
		}
	}
</script>

<div class="flex flex-wrap items-start justify-between gap-4">
	<div>
		<h1 class="text-content text-lg font-semibold">SSH keys</h1>
		<p class="text-content-muted mt-1 text-sm">
			Your Git SSH public key is safe to share with Git providers. The private key is delivered only
			to your workspace agents.
		</p>
	</div>
	<span bind:this={regenerateTrigger} class="contents">
		<Button
			variant="outline"
			loading={regeneration.pending}
			disabled={keyQuery.isPending || regeneration.pending}
			onclick={openRegeneration}
		>
			Regenerate key
		</Button>
	</span>
</div>

<p class="text-content-muted mt-4 text-sm" role="status" aria-live="polite">
	{regenerationSuccess}
</p>

{#if keyQuery.isPending}
	<p class="text-content-muted mt-6 text-sm">Loading Git SSH key…</p>
{:else if keyQuery.isError && (keyQuery.error as ApiError)?.status !== 404}
	<Card class="mt-6 p-5">
		<EmptyState
			title="Could not load Git SSH key"
			description={errorMessage(keyQuery.error, 'Git SSH key management is unavailable.')}
		/>
	</Card>
{:else if !keyQuery.data}
	<Card class="mt-6 p-5">
		<EmptyState
			title="No Git SSH key yet"
			description="Generate a keypair for this account. Regeneration replaces the private key used by workspace agents."
		/>
	</Card>
{:else}
	<Card class="mt-6 p-5">
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div>
				<h2 class="text-content text-sm font-semibold">Ed25519 public key</h2>
				<p class="text-content-muted mt-1 text-xs">
					Updated {new Date(keyQuery.data.updated_at).toLocaleString()}
				</p>
			</div>
			<Button size="sm" variant="secondary" onclick={() => void copy(keyQuery.data as GitSshKey)}>
				{copied ? 'Copied' : 'Copy public key'}
			</Button>
		</div>
		<pre
			class="border-line bg-surface text-content mt-4 max-w-full overflow-x-auto rounded-md border p-3 text-xs break-all whitespace-pre-wrap"
			aria-label="Git SSH public key">{keyQuery.data.public_key}</pre>
		<p class="text-content-muted mt-3 text-sm">
			Regenerating invalidates the current key used by existing workspace agents. Git providers must be
			updated with the new public key; affected workspaces may need to be rebuilt.
		</p>
	</Card>
{/if}

<GitSshKeyRegenerationDialog
	open={regeneration.open}
	pending={regeneration.pending}
	error={regeneration.error}
	publicKey={keyQuery.data?.public_key}
	returnFocus={regenerateTrigger}
	onCancel={cancelRegeneration}
	onEscape={escapeRegeneration}
	onConfirm={() => void confirmRegeneration()}
/>
