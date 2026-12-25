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

function requiredPublicString(
	value: Record<string, unknown>,
	field: keyof GitSshKey
): string {
	const fieldValue = value[field];
	if (typeof fieldValue !== 'string' || fieldValue.trim().length === 0) {
		throw new Error(`Invalid Git SSH key response: ${field} must be a non-empty string.`);
	}
	return fieldValue;
}

function requiredTimestamp(
	value: Record<string, unknown>,
	field: 'created_at' | 'updated_at'
): string {
	const timestamp = requiredPublicString(value, field);
	if (!Number.isFinite(Date.parse(timestamp))) {
		throw new Error(`Invalid Git SSH key response: ${field} must be a valid timestamp.`);
	}
	return timestamp;
}

/**
 * Project an untrusted wire value onto the four public fields before it can
 * reach a query cache or rendered output. Unknown fields are never copied,
 * and malformed public fields are rejected rather than silently repaired.
 */
export function publicGitSshKey(value: unknown): GitSshKey {
	if (typeof value !== 'object' || value === null || Array.isArray(value)) {
		throw new Error('Invalid Git SSH key response: expected an object.');
	}

	const record = value as Record<string, unknown>;
	return {
		user_id: requiredPublicString(record, 'user_id'),
		public_key: requiredPublicString(record, 'public_key'),
		created_at: requiredTimestamp(record, 'created_at'),
		updated_at: requiredTimestamp(record, 'updated_at'),
	};
}

/** Read only the public half; private key material is agent-only. */
export async function getGitSshKey(user = 'me'): Promise<GitSshKey> {
	const value = await api<unknown>(keyPath(user));
	return publicGitSshKey(value);
}

/** Replace the pair and return only its new public half. */
export async function regenerateGitSshKey(user = 'me'): Promise<GitSshKey> {
	const value = await api<unknown>(keyPath(user), { method: 'PUT' });
	return publicGitSshKey(value);
}

/** Copy the authorized-key line without ever requesting the private half. */
export async function copyPublicKey(publicKey: string): Promise<void> {
	if (!globalThis.navigator?.clipboard) {
		throw new Error('Clipboard access is unavailable in this browser.');
	}
	await globalThis.navigator.clipboard.writeText(publicKey);
}
