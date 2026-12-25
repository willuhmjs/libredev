import { readFileSync } from 'node:fs';
import { render } from 'svelte/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
	query: {
		data: undefined as unknown,
		error: null as unknown,
		isPending: false,
		isError: false
	},
	setCurrentGitSshKeyQueryData: () => undefined,
	regenerate: async () => {
		throw new Error('The render test must not regenerate a key');
	},
	copyPublicKey: async () => undefined,
	toastSuccess: () => undefined,
	toastError: () => undefined
}));

vi.mock('@tanstack/svelte-query', () => ({
	createQuery: () => mocks.query,
	useQueryClient: () => ({}),
	queryOptions: (options: unknown) => options
}));

vi.mock('$lib/api/ssh-keys', () => ({
	copyPublicKey: mocks.copyPublicKey,
	regenerateGitSshKey: mocks.regenerate
}));

vi.mock('$lib/api/queries/ssh-keys', () => ({
	currentGitSshKeyQueryOptions: () => ({}),
	setCurrentGitSshKeyQueryData: mocks.setCurrentGitSshKeyQueryData
}));

vi.mock('$lib/toast', () => ({
	toast: { success: mocks.toastSuccess, error: mocks.toastError }
}));

import SSHKeysPage from './+page.svelte';

const pageSource = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');
const dialogSource = readFileSync(
	new URL('./git-ssh-key-regeneration-dialog.svelte', import.meta.url),
	'utf8'
);
const reportSource = readFileSync(
	new URL('../../../../../../../reports/git-ssh-key-regeneration-confirmation.md', import.meta.url),
	'utf8'
);

beforeEach(() => {
	mocks.query.data = {
		user_id: 'user-id',
		public_key: 'ssh-ed25519 PUBLIC_CANARY\n',
		created_at: '2026-01-01T00:00:00Z',
		updated_at: '2026-01-02T00:00:00Z',
		private_key: 'CANARY_PRIVATE_KEY'
	};
	mocks.query.error = null;
	mocks.query.isPending = false;
	mocks.query.isError = false;
});

describe('SSH keys route confirmation wiring', () => {
	it('opens a confirmation instead of calling regeneration from the trigger', () => {
		expect(pageSource).toContain('onclick={openRegeneration}');
		expect(pageSource).toContain("() => regenerateGitSshKey('me')");
		expect(pageSource).toContain('onConfirm={() => void confirmRegeneration()}');
		expect(pageSource).not.toContain('onclick={() => void regenerate()}');
	});

	it('passes only the public key to the dialog and caches public metadata', () => {
		expect(pageSource).toContain('publicKey={keyQuery.data?.public_key}');
		expect(pageSource).toContain('setCurrentGitSshKeyQueryData(queryClient, key);');
		expect(pageSource).not.toContain('queryClient.setQueryData');
		expect(pageSource).not.toContain('private_key');
	});

	it('renders the route without exposing private material', () => {
		const body = render(SSHKeysPage).body;

		expect(body).toContain('ssh-ed25519 PUBLIC_CANARY');
		expect(body).toContain('Updated');
		expect(body).toContain('Copy public key');
		expect(body).not.toContain('CANARY_PRIVATE_KEY');
		expect(body).toContain('Regenerate Git SSH key?');
	});

	it('pins Escape, modal focus, return-focus, and live-region wiring', () => {
		expect(dialogSource).toContain("event.key === 'Escape'");
		expect(dialogSource).toContain('handleNativeCancel');
		expect(dialogSource).toContain('dialog.showModal()');
		expect(dialogSource).toContain('dialog.close()');
		expect(dialogSource).toContain('focusReturn()');
		expect(dialogSource).toContain('tabFocusDecision(');
		expect(dialogSource).toContain('aria-labelledby=');
		expect(dialogSource).toContain('aria-describedby=');
		expect(dialogSource).toContain('role="status"');
		expect(dialogSource).toContain('role="alert"');
		expect(dialogSource).not.toContain('window.confirm');
		expect(dialogSource).not.toContain('globalThis.confirm');
	});

	it('documents the installation-help handoff without fabricating a link', () => {
		expect(reportSource).toContain('Gate 114 installation-help handoff');
		expect(reportSource).toContain('git-ssh-key-regeneration-dialog.svelte');
		expect(reportSource).toContain('verified public installation page/route');
		expect(reportSource).not.toContain('https://');
		expect(reportSource).not.toContain('http://');
		expect(dialogSource).not.toContain('href={');
		expect(dialogSource).not.toContain('https://');
		expect(dialogSource).not.toContain('http://');
	});
});
