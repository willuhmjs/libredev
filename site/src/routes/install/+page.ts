import type { PageLoad } from './$types';
import { parseInstallMetadata } from './install';

export const load: PageLoad = async ({ fetch }) => {
	try {
		const response = await fetch('/api/v1/cli-install', {
			headers: { accept: 'application/json' },
		});
		if (!response.ok) return { metadata: null };
		return { metadata: parseInstallMetadata(await response.json()) };
	} catch {
		// An unreachable control plane is an unavailable installation, not a
		// reason to invent an external download location.
		return { metadata: null };
	}
};
