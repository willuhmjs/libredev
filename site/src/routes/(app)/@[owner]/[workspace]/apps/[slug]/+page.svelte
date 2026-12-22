<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/stores';
	// Embedded app view placeholder (code-server etc., spec 09 link rules).
	// The real view renders <iframe src={await getAppHref(app, ws, agent)} />
	// with health/offline panels around it.
	const params = $derived($page.params);
	const target = $derived(`/@${params.owner}/${params.workspace}/apps/${params.slug}/`);
</script>

<div class="bg-canvas flex h-full min-h-screen flex-col">
	<div
		class="border-line text-content-muted flex h-10 items-center justify-between border-b px-4 text-xs"
	>
		<span class="font-code">{target}</span>
		<a class="hover:text-content" href={resolve('/(app)/workspaces')}>close</a>
	</div>
	<div class="flex flex-1 items-center justify-center p-6">
		<div class="border-line max-w-md rounded-lg border border-dashed p-8 text-center">
			<p class="text-content text-sm font-medium">{params.slug}</p>
			<p class="text-content-muted mt-1 text-sm">
				App traffic is served by the control plane at this path (with the
				<code class="font-code text-xs">.{'{agent}'}</code> suffix). The iframe mounts here once agents
				report listening apps.
			</p>
		</div>
	</div>
</div>
