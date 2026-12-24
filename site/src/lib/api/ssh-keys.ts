/** Public metadata for the per-user Git SSH keypair. */
import { api } from './client';

export interface GitSshKey {
	user_id: string;
	public_key: string;
	created_at: string;
	updated_at: string;
}

function keyPath(user = 'me'): string {
	return `/users/${encodeURIComponent(user)}/gitsshkey`;
}

/** Read only the public half; private key material is agent-only. */
export function getGitSshKey(user = 'me'): Promise<GitSshKey> {
	return api<GitSshKey>(keyPath(user));
}

/** Replace the pair and return only its new public half. */
export function regenerateGitSshKey(user = 'me'): Promise<GitSshKey> {
	return api<GitSshKey>(keyPath(user), { method: 'PUT' });
}

/** Copy the authorized-key line without ever requesting the private half. */
export async function copyPublicKey(publicKey: string): Promise<void> {
	if (!globalThis.navigator?.clipboard) {
		throw new Error('Clipboard access is unavailable in this browser.');
	}
	await globalThis.navigator.clipboard.writeText(publicKey);
}
