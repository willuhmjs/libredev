import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	copyPublicKey,
	getGitSshKey,
	publicGitSshKey,
	regenerateGitSshKey,
	type GitSshKey,
} from './ssh-keys';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const key: GitSshKey = {
	user_id: 'user-id',
	public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest public\n',
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-02T00:00:00Z',
};

const malformedPublicValues: Array<[string, unknown]> = [
	['a null payload', null],
	['an array payload', []],
	['an empty user id', { ...key, user_id: ' ' }],
	['a non-string public key', { ...key, public_key: 42 }],
	['a missing creation timestamp', { ...key, created_at: undefined }],
	['an invalid update timestamp', { ...key, updated_at: 'not-a-timestamp' }],
];

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function hostileKey(): Record<string, unknown> {
	return {
		...key,
		private_key: 'CANARY_PRIVATE_KEY',
		unknown_secret: 'CANARY_UNKNOWN_SECRET',
		nested_unknown: { token: 'CANARY_NESTED_SECRET' },
	};
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('Git SSH key API', () => {
	it('projects hostile GET and PUT responses before returning public metadata', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(hostileKey()));
		vi.stubGlobal('fetch', fetchMock);
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });

		const read = await getGitSshKey();
		expect(read).toEqual(key);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/me/gitsshkey');

		const regenerated = await regenerateGitSshKey();
		expect(regenerated).toEqual(key);
		expect(fetchMock.mock.calls[1][0]).toBe('/api/v1/users/me/gitsshkey');
		expect(fetchMock.mock.calls[1][1]?.method).toBe('PUT');
		expect(new Headers(fetchMock.mock.calls[1][1]?.headers).get('X-CSRF-Token')).toBe('proof');
		expect(JSON.stringify([read, regenerated])).not.toContain('CANARY_');
	});

	it.each(malformedPublicValues)(
		'rejects %s instead of returning it as public data',
		(_label, value) => {
			expect(() => publicGitSshKey(value)).toThrow('Invalid Git SSH key response');
		}
	);

	it('rejects a malformed PUT response without echoing hostile field values', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse({ ...hostileKey(), updated_at: null })
		);
		vi.stubGlobal('fetch', fetchMock);
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });

		const error = await regenerateGitSshKey().catch((cause: unknown) => cause);
		expect(error).toBeInstanceOf(Error);
		expect((error as Error).message).toContain('updated_at');
		expect((error as Error).message).not.toContain('CANARY_');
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
