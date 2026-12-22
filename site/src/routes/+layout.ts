import { api } from '$lib/api/client';
import type { BrandingSettings, LocalBuildInfo, User } from '$lib/api/types.gen';

// SPA served statically (adapter-static fallback); the control plane owns
// /api/v1. Bootstrap data (session, build info, branding) lands here as a
// hydration blob so first paint does not waterfall (spec 12).
export const ssr = false;
export const csr = true;
export const prerender = false;

async function safe<T>(fetcher: typeof globalThis.fetch, path: string): Promise<T | null> {
	try {
		return await api<T>(path, { fetch: fetcher });
	} catch {
		return null;
	}
}

export const load = async ({ fetch }: { fetch: typeof globalThis.fetch }) => {
	const [me, buildInfo, branding] = await Promise.all([
		safe<User>(fetch, '/users/me'),
		safe<LocalBuildInfo>(fetch, '/buildinfo'),
		safe<BrandingSettings>(fetch, '/settings/branding'),
	]);
	return { me, buildInfo, branding };
};
