<script lang="ts">
	import { createQuery } from '@tanstack/svelte-query';
	import { page } from '$app/stores';
	import type { User } from '$lib/api/types.gen';
	import { appearanceQueryOptions } from '$lib/api/queries/directories';
	import { applyAppearance, clearAppearance } from '$lib/appearance';

	const me = $derived(($page.data.me as User | null | undefined) ?? null);
	const appearance = createQuery(() => appearanceQueryOptions(me?.id));

	$effect(() => {
		const settings = appearance.data;
		if (!settings) {
			clearAppearance();
			return;
		}
		const media = globalThis.matchMedia?.('(prefers-color-scheme: dark)');
		const update = () => applyAppearance(settings, media?.matches ? 'dark' : 'light');
		update();
		media?.addEventListener('change', update);
		return () => media?.removeEventListener('change', update);
	});
</script>
