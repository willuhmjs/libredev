import type { GitSshKey } from '$lib/api/ssh-keys';

export interface GitSshKeyRegenerationState {
	open: boolean;
	pending: boolean;
	error: string | null;
}

export function createGitSshKeyRegenerationState(): GitSshKeyRegenerationState {
	return { open: false, pending: false, error: null };
}

/** Opening the confirmation never performs the mutation. */
export function openGitSshKeyRegeneration(state: GitSshKeyRegenerationState): void {
	if (state.pending) return;
	state.error = null;
	state.open = true;
}

/** Cancel is deliberately inert while a confirmed request is in flight. */
export function cancelGitSshKeyRegeneration(state: GitSshKeyRegenerationState): void {
	if (state.pending) return;
	state.open = false;
	state.error = null;
}

/** Escape has the same no-request semantics as the explicit Cancel button. */
export function escapeGitSshKeyRegeneration(state: GitSshKeyRegenerationState): void {
	cancelGitSshKeyRegeneration(state);
}

/**
 * Run the PUT only after an explicit confirmation. The returned key is the
 * successful result; errors stay in the open dialog for an honest retry.
 */
export async function confirmGitSshKeyRegeneration(
	state: GitSshKeyRegenerationState,
	regenerate: () => Promise<GitSshKey>,
	errorMessage: (error: unknown) => string
): Promise<GitSshKey | null> {
	if (!state.open || state.pending) return null;

	state.pending = true;
	state.error = null;
	try {
		const key = await regenerate();
		state.open = false;
		return key;
	} catch (error) {
		state.error = errorMessage(error);
		return null;
	} finally {
		state.pending = false;
	}
}

/** Keep only the public metadata in the query cache and rendered output. */
export function publicGitSshKey(key: GitSshKey): GitSshKey {
	return {
		user_id: key.user_id,
		public_key: key.public_key,
		created_at: key.created_at,
		updated_at: key.updated_at
	};
}

export interface FocusTrapControl {
	tabIndex: number;
	focus(): void;
}

export interface TabFocusDecision<T extends FocusTrapControl> {
	target: T | null;
	preventDefault: boolean;
}

/**
 * Decide where Tab should go when native dialog focus wrapping is not enough.
 * The component supplies the currently enabled controls and focus location.
 */
export function tabFocusDecision<T extends FocusTrapControl>(
	controls: readonly T[],
	activeElement: unknown,
	activeIsInsideDialog: boolean,
	activeIsDialog: boolean,
	shiftKey: boolean
): TabFocusDecision<T> {
	if (controls.length === 0) return { target: null, preventDefault: true };

	const first = controls[0];
	const last = controls[controls.length - 1];
	const focusIsOutside = !activeIsInsideDialog && !activeIsDialog;

	if (shiftKey && (activeElement === first || focusIsOutside || activeIsDialog)) {
		return { target: last, preventDefault: true };
	}
	if (!shiftKey && (activeElement === last || focusIsOutside || activeIsDialog)) {
		return { target: first, preventDefault: true };
	}
	return { target: null, preventDefault: false };
}
