<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import Button from '$lib/components/ui/button.svelte';
	import Card from '$lib/components/ui/card.svelte';
	import { appearanceQueryOptions, saveAppearance } from '$lib/api/queries/directories';
	import { ApiError } from '$lib/api/client';
	import { toast } from '$lib/toast';

	const appearance = createQuery(() => appearanceQueryOptions());

	let theme = $state<'system' | 'light' | 'dark'>('system');
	let saving = $state(false);

	$effect(() => {
		const stored = appearance.data?.theme_option;
		if (stored === 'light' || stored === 'dark' || stored === 'system') theme = stored;
	});

	async function save() {
		saving = true;
		try {
			await saveAppearance({ theme_option: theme });
			toast.success('Appearance saved');
		} catch (err) {
			toast.error(err instanceof ApiError ? err.message : 'Could not save appearance');
		} finally {
			saving = false;
		}
	}
</script>

<h1 class="text-content text-lg font-semibold">Appearance</h1>
<p class="text-content-muted mt-1 text-sm">
	Theme follows the OS by default (light/dark via system preference only).
</p>

<Card class="mt-6 p-5">
	<h2 class="text-content text-sm font-semibold">Theme</h2>
	<div class="mt-3 flex flex-col gap-2 text-sm" role="radiogroup" aria-label="Theme">
		{#each [['system', 'Follow OS (default)'], ['light', 'Force light'], ['dark', 'Force dark']] as [value, label] (value)}
			<label class="flex items-center gap-2">
				<input
					type="radio"
					name="theme"
					{value}
					bind:group={theme}
					class="accent-[var(--ld-action)]"
				/>
				<span>{label}</span>
			</label>
		{/each}
	</div>
	<p class="text-content-faint mt-3 text-xs">
		Saved to your account. UI text uses Inter; code and terminal surfaces use JetBrains Mono.
	</p>
	<div class="mt-4">
		<Button loading={saving} onclick={save}>Save</Button>
	</div>
</Card>
