import { QueryClient } from '@tanstack/svelte-query';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { copyPublicKey, regenerateGitSshKey, type GitSshKey } from '../ssh-keys';
import {
	currentGitSshKeyQueryOptions,
	gitSshKeys,
	setCurrentGitSshKeyQueryData,
} from './ssh-keys';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const key: GitSshKey = {
	user_id: 'user-id',
	public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest public\n',
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-02T00:00:00Z',
};

const clients: QueryClient[] = [];

function createQueryClient(): QueryClient {
	const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
	clients.push(client);
	return client;
}

function jsonResponse(body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status: 200,
		headers: { 'Content-Type': 'application/json' },
	});
}

function hostileKey(overrides: Record<string, unknown> = {}): Record<string, unknown> {
	return {
		...key,
		private_key: 'CANARY_PRIVATE_KEY',
		unknown_secret: 'CANARY_UNKNOWN_SECRET',
		nested_unknown: { token: 'CANARY_NESTED_SECRET' },
		...overrides,
	};
}

function cacheSnapshot(client: QueryClient): string {
	return JSON.stringify(
		client.getQueryCache().getAll().map((query) => ({
			queryKey: query.queryKey,
			state: query.state,
			errorMessage: query.state.error instanceof Error ? query.state.error.message : null,
		})),
	);
}

afterEach(() => {
	for (const client of clients) client.clear();
	clients.length = 0;
	vi.unstubAllGlobals();
});

describe('Git SSH key query-cache projection', () => {
	it('stores only projected public data after a hostile initial GET', async () => {
		const fetchMock = vi.fn<Fetch>(async () => jsonResponse(hostileKey()));
		vi.stubGlobal('fetch', fetchMock);
		const client = createQueryClient();

		await client.fetchQuery(currentGitSshKeyQueryOptions());

		const cached = client.getQueryData<GitSshKey>(gitSshKeys.current());
		expect(cached).toEqual(key);
		expect(cached).not.toHaveProperty('private_key');
		expect(cached).not.toHaveProperty('unknown_secret');
		expect(cacheSnapshot(client)).not.toContain('CANARY_');
		expect(client.getQueryCache().getAll().map((query) => query.queryKey)).toEqual([
			gitSshKeys.current(),
		]);
		expect(fetchMock).toHaveBeenCalledTimes(1);

		const writeText = vi.fn((_text: string) => Promise.resolve());
		vi.stubGlobal('navigator', { clipboard: { writeText } });
		if (!cached) throw new Error('expected projected query data');
		await copyPublicKey(cached.public_key);
		expect(writeText).toHaveBeenCalledWith(key.public_key);
	});

	it('stores only projected public data after a hostile PUT and successful cache write', async () => {
		const regeneratedKey: GitSshKey = {
			...key,
			public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINew public\n',
			updated_at: '2026-01-03T00:00:00Z',
		};
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse(
				hostileKey({
					...regeneratedKey,
					private_key: 'CANARY_PUT_PRIVATE_KEY',
					unknown_secret: 'CANARY_PUT_UNKNOWN_SECRET',
				}),
			),
		);
		vi.stubGlobal('fetch', fetchMock);
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const client = createQueryClient();
		setCurrentGitSshKeyQueryData(client, key);

		const regenerated = await regenerateGitSshKey();
		setCurrentGitSshKeyQueryData(client, regenerated);

		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(fetchMock.mock.calls[0][1]?.method).toBe('PUT');
		expect(client.getQueryData(gitSshKeys.current())).toEqual(regeneratedKey);
		expect(cacheSnapshot(client)).not.toContain('CANARY_');
	});

	it('reprojects an untrusted value at the cache-write boundary itself', () => {
		const client = createQueryClient();

		setCurrentGitSshKeyQueryData(client, hostileKey());

		expect(client.getQueryData(gitSshKeys.current())).toEqual(key);
		expect(cacheSnapshot(client)).not.toContain('CANARY_');
	});

	it('fails a malformed GET honestly without caching data or canary values', async () => {
		const fetchMock = vi.fn<Fetch>(async () =>
			jsonResponse(hostileKey({ public_key: { secret: 'CANARY_MALFORMED_PUBLIC_KEY' } }))
		);
		vi.stubGlobal('fetch', fetchMock);
		const client = createQueryClient();

		const error = await client
			.fetchQuery(currentGitSshKeyQueryOptions())
			.catch((cause: unknown) => cause);

		expect(error).toBeInstanceOf(Error);
		expect((error as Error).message).toContain('public_key');
		expect(client.getQueryData(gitSshKeys.current())).toBeUndefined();
		expect(cacheSnapshot(client)).not.toContain('CANARY_');
	});
});
