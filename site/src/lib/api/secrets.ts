import { api } from './client';

/** Value-free user-secret metadata returned by the REST API. */
export interface UserSecret {
	id: string;
	name: string;
	description: string;
	env_name: string;
	file_path: string;
	enabled: boolean;
	created_at: string;
	updated_at: string;
}

export interface CreateUserSecretInput {
	name: string;
	description?: string;
	/** Write-only plaintext; never present in a UserSecret response. */
	value: string;
	env_name?: string;
	file_path?: string;
	enabled?: boolean;
}

export interface UpdateUserSecretInput {
	description?: string;
	/** Omit to keep the current value. */
	value?: string;
	env_name?: string;
	file_path?: string;
	enabled?: boolean;
}

export interface UserSecretCapabilities {
	file_path_delivery_enabled: boolean;
}

export const USER_SECRET_IMPORT_MAX_BYTES = 1024 * 1024;

export type UserSecretImportFormat = 'env' | 'json' | 'yaml';

export interface ImportUserSecretsInput {
	format: UserSecretImportFormat;
	/** The complete serialized document; the server performs all parsing. */
	content: string;
}

export interface UserSecretImportSummary {
	created: number;
	/** Names of imported rows which have no environment delivery target. */
	warnings: string[];
}

/** Infer only the transport format; never parse secret values in the browser. */
export function inferUserSecretImportFormat(fileName: string): UserSecretImportFormat | null {
	const parts = fileName.split('.');
	if (parts.length < 2) return null;
	const extension = parts.at(-1)?.toLowerCase();
	if (extension === 'env') return 'env';
	if (extension === 'json') return 'json';
	if (extension === 'yaml' || extension === 'yml') return 'yaml';
	return null;
}

/** Derive the user-facing summary from value-free metadata returned by the route. */
export function summarizeUserSecretImport(secrets: UserSecret[]): UserSecretImportSummary {
	return {
		created: secrets.length,
		warnings: secrets.filter((secret) => !secret.env_name).map((secret) => secret.name),
	};
}

function collectionPath(organizationId: string): string {
	return `/users/me/secrets?organization=${encodeURIComponent(organizationId)}`;
}

function itemPath(organizationId: string, name: string): string {
	return `/users/me/secrets/${encodeURIComponent(name)}?organization=${encodeURIComponent(organizationId)}`;
}

function batchPath(organizationId: string): string {
	return `/users/me/secrets/batch?organization=${encodeURIComponent(organizationId)}`;
}

export function listUserSecrets(organizationId: string): Promise<UserSecret[]> {
	return api<UserSecret[]>(collectionPath(organizationId));
}

export function getUserSecret(organizationId: string, name: string): Promise<UserSecret> {
	return api<UserSecret>(itemPath(organizationId, name));
}

export function createUserSecret(
	organizationId: string,
	input: CreateUserSecretInput
): Promise<UserSecret> {
	return api<UserSecret>(collectionPath(organizationId), { method: 'POST', body: input });
}

export function updateUserSecret(
	organizationId: string,
	name: string,
	input: UpdateUserSecretInput
): Promise<UserSecret> {
	return api<UserSecret>(itemPath(organizationId, name), { method: 'PATCH', body: input });
}

export function deleteUserSecret(organizationId: string, name: string): Promise<void> {
	return api<void>(itemPath(organizationId, name), { method: 'DELETE' });
}

/** Atomically import one serialized document through the existing batch route. */
export function importUserSecrets(
	organizationId: string,
	input: ImportUserSecretsInput
): Promise<UserSecret[]> {
	return api<UserSecret[]>(batchPath(organizationId), { method: 'POST', body: input });
}

export function getUserSecretCapabilities(): Promise<UserSecretCapabilities> {
	return api<UserSecretCapabilities>('/deployment/user-secrets/capabilities');
}
