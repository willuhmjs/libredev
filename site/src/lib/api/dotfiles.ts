/** First-party dotfiles repository configuration and CLI lifecycle projection. */
import { api } from './client';

export type DotfilesStatus = 'never' | 'success' | 'failure';

export interface DotfilesConflict {
	source: string;
	destination: string;
	backup: string;
}

export interface DotfilesSettings {
	repository: string;
	branch: string | null;
	status: DotfilesStatus;
	last_success_at: string | null;
	last_failure_at: string | null;
	last_error: string | null;
	conflicts: DotfilesConflict[];
	install_script: string | null;
	instructions: string[];
}

export interface DotfilesConfigInput {
	repository: string;
	branch?: string | null;
}

function dotfilesPath(user = 'me'): string {
	return `/users/${encodeURIComponent(user)}/dotfiles`;
}

/** Read the caller's repository and the latest CLI lifecycle projection. */
export function getDotfiles(user = 'me'): Promise<DotfilesSettings> {
	return api<DotfilesSettings>(dotfilesPath(user));
}

/** Save repository configuration without executing an install script here. */
export function updateDotfiles(
	input: DotfilesConfigInput,
	user = 'me'
): Promise<DotfilesSettings> {
	return api<DotfilesSettings>(dotfilesPath(user), { method: 'PUT', body: input });
}
