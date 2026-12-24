<script lang="ts">
	import { createMutation, createQuery, useQueryClient } from '@tanstack/svelte-query';
	import { ApiError } from '$lib/api/client';
	import {
		dotfilesKeys,
		dotfilesQueryOptions,
		updateDotfilesMutationOptions,
	} from '$lib/api/queries/dotfiles';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import QueryState from '$lib/components/query-state.svelte';

	const settings = createQuery(() => dotfilesQueryOptions());
	const update = createMutation(() => updateDotfilesMutationOptions());
	const queryClient = useQueryClient();

	let repository = $state('');
	let branch = $state('');
	let loadedKey = $state('');
	let saveError = $state<string | null>(null);
	let saved = $state(false);

	// Populate the form after the first fetch without overwriting edits on a
	// background refetch. The key includes the branch as well as the URL.
	$effect(() => {
		const current = settings.data;
		if (!current) return;
		const key = `${current.repository}\n${current.branch ?? ''}`;
		if (loadedKey === key) return;
		repository = current.repository;
		branch = current.branch ?? '';
		loadedKey = key;
	});

	function errorMessage(error: unknown, fallback: string): string {
		return error instanceof ApiError && error.message ? error.message : fallback;
	}

	function formatWhen(value: string | null | undefined): string {
		if (!value) return 'never';
		const date = new Date(value);
		return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
	}

	async function save(event: SubmitEvent): Promise<void> {
		event.preventDefault();
		if (update.isPending) return;
		const repositoryValue = repository.trim();
		if (!repositoryValue) {
			saveError = 'Enter a Git repository URL.';
			return;
		}
		saveError = null;
		saved = false;
		try {
			const updated = await update.mutateAsync({
				repository: repositoryValue,
				branch: branch.trim() || null,
			});
			queryClient.setQueryData(dotfilesKeys.current(), updated);
			saved = true;
		} catch (error) {
			saveError = errorMessage(error, 'Could not save dotfiles configuration.');
		}
	}
</script>

<div class="mb-6">
	<h1 class="text-content text-lg font-semibold">Dotfiles</h1>
	<p class="text-content-muted mt-1 text-sm">
		Configure the repository used by the workspace CLI. Updates clone or fast-forward on container
		start; recognized install scripts require explicit confirmation.
	</p>
</div>

<QueryState
	pending={settings.isPending}
	error={settings.error}
	hasData={settings.data !== undefined}
	loadingText="Loading dotfiles configuration…"
	errorTitle="Dotfiles settings unavailable"
	errorDescription="The repository and lifecycle state could not be loaded."
	onRetry={() => void settings.refetch()}
>
	<div class="flex flex-col gap-5">
		<Card class="p-5">
			<h2 id="dotfiles-configuration-title" class="text-content text-sm font-semibold">
				Repository configuration
			</h2>
			<form class="mt-4 flex flex-col gap-4" onsubmit={save} aria-labelledby="dotfiles-configuration-title">
				<div>
					<label for="dotfiles-repository" class="text-content text-sm font-medium">
						Git repository URL
					</label>
					<input
						id="dotfiles-repository"
						name="repository"
						type="text"
						required
						autocomplete="off"
						bind:value={repository}
						class="border-line bg-canvas text-content mt-1 w-full rounded-md border px-3 py-2 text-sm"
						placeholder="https://github.com/you/dotfiles.git"
					/>
				</div>
				<div>
					<label for="dotfiles-branch" class="text-content text-sm font-medium">
						Branch <span class="text-content-muted font-normal">(optional)</span>
					</label>
					<input
						id="dotfiles-branch"
						name="branch"
						type="text"
						autocomplete="off"
						bind:value={branch}
						class="border-line bg-canvas text-content mt-1 w-full rounded-md border px-3 py-2 text-sm"
						placeholder="main"
					/>
				</div>
				{#if saveError}
					<p class="text-sm text-[var(--ld-danger)]" role="alert">{saveError}</p>
				{/if}
				{#if saved}
					<p class="text-sm text-[var(--ld-success)]" role="status">
						Repository configuration saved. The next workspace start will apply it.
					</p>
				{/if}
				<div>
					<Button type="submit" loading={update.isPending}>Save configuration</Button>
				</div>
			</form>
		</Card>

		{#if settings.data}
			<Card class="p-5">
				<h2 class="text-content text-sm font-semibold">Lifecycle status</h2>
				{#if settings.data.status === 'success'}
					<p class="mt-2 text-sm text-[var(--ld-success)]" role="status">
						Last dotfiles update succeeded {formatWhen(settings.data.last_success_at)}.
					</p>
				{:else if settings.data.status === 'failure'}
					<p class="mt-2 text-sm text-[var(--ld-danger)]" role="alert">
						Last dotfiles update failed {formatWhen(settings.data.last_failure_at)}.
					</p>
					{#if settings.data.last_error}
						<p class="text-content-muted mt-2 text-sm">{settings.data.last_error}</p>
					{/if}
				{:else}
					<p class="text-content-muted mt-2 text-sm" role="status">
						No dotfiles lifecycle run has been recorded yet.
					</p>
				{/if}
				{#if settings.data.status === 'success' && settings.data.last_failure_at}
					<p class="text-content-muted mt-2 text-xs">
						Previous failure: {formatWhen(settings.data.last_failure_at)}.
					</p>
				{/if}
				{#if settings.data.install_script}
					<p class="text-content-muted mt-2 text-xs">
						Install script: <code>{settings.data.install_script}</code>
					</p>
				{/if}
			</Card>

			{#if settings.data.conflicts.length > 0}
				<section
					class="border-line rounded-md border p-5"
					aria-labelledby="dotfiles-conflicts-title"
				>
					<h2 id="dotfiles-conflicts-title" class="text-content text-sm font-semibold">
						Symlink conflicts and backups
					</h2>
					<p class="text-content-muted mt-1 text-sm">
						Existing files were preserved with a <code>.bak</code> suffix; review them before
						changing the new symlinks.
					</p>
					<ul class="mt-3 flex flex-col gap-2 text-sm">
						{#each settings.data.conflicts as conflict (conflict.destination)}
							<li>
								<code>{conflict.destination}</code> preserved as
								<code>{conflict.backup}</code>
							</li>
						{/each}
					</ul>
				</section>
			{/if}

			{#if settings.data.instructions.length > 0}
				<section
					class="border-line rounded-md border p-5"
					aria-labelledby="dotfiles-install-instructions-title"
				>
					<h2
						id="dotfiles-install-instructions-title"
						class="text-content text-sm font-semibold"
					>
						Install and recovery instructions
					</h2>
					<ol class="mt-3 flex list-decimal flex-col gap-2 pl-5 text-sm">
						{#each settings.data.instructions as instruction}
							<li>{instruction}</li>
						{/each}
					</ol>
					<p class="text-content-muted mt-4 text-xs">
						For the latest CLI state, run <code>libredev dotfiles --status --json</code> in the
						workspace.
					</p>
				</section>
			{/if}
		{/if}
	</div>
</QueryState>
