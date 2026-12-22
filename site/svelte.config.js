import adapter from '@sveltejs/adapter-static';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';

/** @type {import('@sveltejs/kit').Config} */
const config = {
	preprocess: vitePreprocess(),
	kit: {
		// The fallback page's inline bootstrap script is admitted by the
		// server's CSP via a build-stable sha256 hash computed at boot
		// (embedded.rs); keep SvelteKit's default inline emitter.
		// Single-page app: the libredev server serves the static bundle from
		// site/out and owns /api/v1. Unknown routes fall back to index.html so
		// client-side routing works for deep links (spec 19).
		adapter: adapter({
			pages: 'out',
			assets: 'out',
			fallback: 'index.html',
			precompress: false,
			strict: false,
		}),
	},
};

export default config;
