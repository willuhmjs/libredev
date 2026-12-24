<script lang="ts">
	import { resolve } from '$app/paths';
	import { cn } from '$lib/utils';

	interface Props {
		href?: `/${string}`;
		class?: string;
	}

	let { href = '/workspaces', class: className }: Props = $props();
</script>

<a
	href={resolve(href)}
	class={cn('text-lg font-semibold lowercase', className)}
	style="letter-spacing: var(--ld-tracking-wordmark)"
>
	libre<span class="text-[var(--ld-accent-500)]">dev</span>
</a>
