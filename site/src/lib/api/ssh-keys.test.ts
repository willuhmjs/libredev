import { afterEach, describe, expect, it, vi } from 'vitest';
import { copyPublicKey, getGitSshKey, regenerateGitSshKey, type GitSshKey } from './ssh-keys';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const key: GitSshKey = {
	user_id: 'user-id',
	public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest public\n',
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-02T00:00:00Z',
};

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('Git SSH key API', () => {
	it('reads and regenerates the current user public key without private material', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(key));
		vi.stubGlobal('fetch', fetchMock);
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });

		await expect(getGitSshKey()).resolves.toEqual(key);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/me/gitsshkey');
		await expect(regenerateGitSshKey()).resolves.toEqual(key);
		expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/users/me/gitsshkey');
		expect(fetchMock.mock.calls[1][1]?.method).toBe('PUT');
		expect(new Headers(fetchMock.mock.calls[1][1]?.headers).get('X-CSRF-Token')).toBe('proof');
		expect(key).not.toHaveProperty('private_key');
	});

	it('encodes an explicit user path segment', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(key));
		vi.stubGlobal('fetch', fetchMock);
		await getGitSshKey('team user');
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/team%20user/gitsshkey');
	});

	it('copies only the supplied public authorized-key line', async () => {
		let copiedText: string | undefined;
		const writeText = vi.fn((text: string): Promise<void> => {
			copiedText = text;
			return Promise.resolve();
		});
		vi.stubGlobal('navigator', { clipboard: { writeText } });
		await copyPublicKey(key.public_key);
		expect(writeText).toHaveBeenCalledOnce();
		expect(writeText).toHaveBeenCalledWith(key.public_key);
		expect(copiedText).toBe(key.public_key);
		expect(copiedText).not.toContain('PRIVATE KEY');
	});

	it('reports unavailable clipboard access instead of falling back to a secret-bearing URL', async () => {
		vi.stubGlobal('navigator', {});
		await expect(copyPublicKey(key.public_key)).rejects.toThrow('Clipboard access');
	});
});
