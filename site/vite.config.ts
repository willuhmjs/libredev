import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';

// The control plane publishes one port (decision F7, spec 31/22 §3.9): 3001.
const backend = process.env.LIBREDEV_BACKEND_URL ?? 'http://localhost:3001';

export default defineConfig({
	plugins: [tailwindcss(), sveltekit()],
	server: {
		// Dev server sits in front of the control plane; the built site is
		// served by the server itself from site/out.
		port: 3000,
		strictPort: true,
		proxy: {
			'/api': {
				target: backend,
				changeOrigin: true,
				ws: true,
				// The server enforces same-origin WS upgrades (terminal
				// origin check). changeOrigin only rewrites Host; rewrite
				// Origin too so the dev proxy presents as a same-origin
				// reverse proxy like a real deployment's front proxy.
				headers: { origin: backend },
			},
		},
	},
});
