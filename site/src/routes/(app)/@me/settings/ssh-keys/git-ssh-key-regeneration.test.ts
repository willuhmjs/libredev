import { render } from 'svelte/server';
import { describe, expect, it, vi } from 'vitest';
import type { GitSshKey } from '$lib/api/ssh-keys';
import GitSshKeyRegenerationDialog from './git-ssh-key-regeneration-dialog.svelte';
import {
	cancelGitSshKeyRegeneration,
	confirmGitSshKeyRegeneration,
	createGitSshKeyRegenerationState,
	escapeGitSshKeyRegeneration,
	openGitSshKeyRegeneration,
	publicGitSshKey,
	tabFocusDecision
} from './git-ssh-key-regeneration';

const key: GitSshKey = {
	user_id: 'user-id',
	public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest public\n',
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-02T00:00:00Z'
};

function renderDialog(
	overrides: { open?: boolean; pending?: boolean; error?: string | null; publicKey?: string } = {}
): string {
	return render(GitSshKeyRegenerationDialog, {
		props: {
			open: overrides.open ?? true,
			pending: overrides.pending ?? false,
			error: overrides.error ?? null,
			publicKey: overrides.publicKey ?? key.public_key,
			onCancel: () => {},
			onEscape: () => {},
			onConfirm: () => {}
		}
	}).body;
}

function focusControl() {
	return { tabIndex: 0, focus: vi.fn() };
}

describe('Git SSH key regeneration confirmation state', () => {
	it('cancellation closes the dialog and produces zero PUT requests', async () => {
		const state = createGitSshKeyRegenerationState();
		const regenerate = vi.fn(async () => key);
		openGitSshKeyRegeneration(state);

		cancelGitSshKeyRegeneration(state);
		const result = await confirmGitSshKeyRegeneration(state, regenerate, () => 'unexpected');

		expect(result).toBeNull();
		expect(state.open).toBe(false);
		expect(regenerate).not.toHaveBeenCalled();
	});

	it('Escape closes the dialog and produces zero PUT requests', async () => {
		const state = createGitSshKeyRegenerationState();
		const regenerate = vi.fn(async () => key);
		openGitSshKeyRegeneration(state);

		escapeGitSshKeyRegeneration(state);
		const result = await confirmGitSshKeyRegeneration(state, regenerate, () => 'unexpected');

		expect(result).toBeNull();
		expect(state.open).toBe(false);
		expect(regenerate).not.toHaveBeenCalled();
	});

	it('explicit confirmation performs exactly one PUT and closes only on success', async () => {
		const state = createGitSshKeyRegenerationState();
		const regenerate = vi.fn(async () => key);
		openGitSshKeyRegeneration(state);

		const result = await confirmGitSshKeyRegeneration(state, regenerate, () => 'failed');

		expect(result).toEqual(key);
		expect(regenerate).toHaveBeenCalledTimes(1);
		expect(state.open).toBe(false);
		expect(state.pending).toBe(false);
		expect(state.error).toBeNull();
	});

	it('pending confirmation prevents duplicate submissions', async () => {
		const state = createGitSshKeyRegenerationState();
		let resolveKey!: (value: GitSshKey) => void;
		const request = new Promise<GitSshKey>((resolve) => {
			resolveKey = resolve;
		});
		const regenerate = vi.fn(() => request);
		openGitSshKeyRegeneration(state);

		const first = confirmGitSshKeyRegeneration(state, regenerate, () => 'failed');
		const duplicate = await confirmGitSshKeyRegeneration(state, regenerate, () => 'failed');

		expect(duplicate).toBeNull();
		expect(regenerate).toHaveBeenCalledTimes(1);
		expect(state.pending).toBe(true);
		resolveKey(key);
		await expect(first).resolves.toEqual(key);
		expect(state.pending).toBe(false);
	});

	it('keeps failures visible and retryable without claiming success', async () => {
		const state = createGitSshKeyRegenerationState();
		const regenerate = vi.fn(async () => {
			throw new Error('PUT refused');
		});
		openGitSshKeyRegeneration(state);

		const result = await confirmGitSshKeyRegeneration(
			state,
			regenerate,
			(error) => (error instanceof Error ? error.message : 'Could not regenerate.')
		);

		expect(result).toBeNull();
		expect(regenerate).toHaveBeenCalledTimes(1);
		expect(state.open).toBe(true);
		expect(state.pending).toBe(false);
		expect(state.error).toBe('PUT refused');
	});

	it('does not mutate while the dialog is closed or a request is pending', async () => {
		const state = createGitSshKeyRegenerationState();
		const regenerate = vi.fn(async () => key);

		await confirmGitSshKeyRegeneration(state, regenerate, () => 'failed');
		openGitSshKeyRegeneration(state);
		state.pending = true;
		await confirmGitSshKeyRegeneration(state, regenerate, () => 'failed');

		expect(regenerate).not.toHaveBeenCalled();
	});
});

describe('public-only key output', () => {
	it('drops private or unknown fields before caching and rendering', () => {
		const keyWithPrivateMaterial = {
			...key,
			private_key: 'CANARY_PRIVATE_KEY',
			unknown_secret: 'CANARY_UNKNOWN_SECRET'
		} as GitSshKey & { private_key: string; unknown_secret: string };

		const publicKey = publicGitSshKey(keyWithPrivateMaterial);

		expect(publicKey).toEqual(key);
		expect(publicKey).not.toHaveProperty('private_key');
		expect(publicKey).not.toHaveProperty('unknown_secret');
		expect(JSON.stringify(publicKey)).not.toContain('CANARY_');
	});
});

describe('accessible regeneration dialog', () => {
	it('names and describes the dialog and explains every regeneration consequence', () => {
		const body = renderDialog();

		expect(body).toContain('role="dialog"');
		expect(body).toContain('aria-labelledby="git-ssh-key-regeneration-title-');
		expect(body).toContain('aria-describedby="git-ssh-key-regeneration-description-');
		expect(body).toContain('aria-modal="true"');
		expect(body).toContain(
			'Regeneration invalidates the current key used by existing workspace agents.'
		);
		expect(body).toContain('Git providers must be');
		expect(body).toContain('updated with the new public key');
		expect(body).toContain('Affected workspaces may need to be rebuilt.');
		expect(body).toContain(key.public_key);
		expect(body).toContain('The private key is never displayed.');
	});

	it('announces pending and errors and keeps keyboard-operable controls', () => {
		const body = renderDialog({ pending: true, error: 'PUT refused' });

		expect(body).toContain('role="status"');
		expect(body).toContain('Regenerating Git SSH key');
		expect(body).toContain('role="alert"');
		expect(body).toContain('PUT refused');
		expect(body).toContain('aria-describedby="git-ssh-key-regeneration-description-');
		expect(body).toContain('git-ssh-key-regeneration-error-');
		expect(body).toContain('Cancel');
		expect(body).toContain('Regenerating…');
		expect(body).toContain('disabled');
	});

	it('wraps Tab and Shift+Tab focus and contains focus when controls are disabled', () => {
		const first = focusControl();
		const last = focusControl();

		const forward = tabFocusDecision([first, last], last, true, false, false);
		expect(forward.preventDefault).toBe(true);
		expect(forward.target).toBe(first);
		forward.target?.focus();
		expect(first.focus).toHaveBeenCalledOnce();

		const backward = tabFocusDecision([first, last], first, true, false, true);
		expect(backward.preventDefault).toBe(true);
		expect(backward.target).toBe(last);
		backward.target?.focus();
		expect(last.focus).toHaveBeenCalledOnce();

		const outside = tabFocusDecision([first, last], {}, false, false, true);
		expect(outside.target).toBe(last);
		const disabled = tabFocusDecision([], {}, true, false, false);
		expect(disabled).toEqual({ target: null, preventDefault: true });
	});
});
