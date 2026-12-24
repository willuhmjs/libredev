import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Mock } from 'vitest';
import {
	getDotfiles,
	updateDotfiles,
	type DotfilesSettings,
} from './dotfiles';
import { dotfilesKeys, dotfilesQueryOptions } from './queries/dotfiles';

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

const settings: DotfilesSettings = {
	repository: 'https://example.invalid/dotfiles.git',
	branch: 'main',
	status: 'success',
	last_success_at: '2026-12-23T00:00:00Z',
	last_failure_at: null,
	last_error: null,
	conflicts: [],
	install_script: null,
	instructions: ['Review the repository before the next start.'],
};

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'Content-Type': 'application/json' },
	});
}

function stubFetch(body: unknown = settings, status = 200): Mock<Fetch> {
	const fetchMock = vi.fn<Fetch>(async () => jsonResponse(body, status));
	vi.stubGlobal('fetch', fetchMock);
	return fetchMock;
}

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('dotfiles settings API', () => {
	it('loads the caller repository and lifecycle projection', async () => {
		const fetchMock = stubFetch();
		await expect(getDotfiles()).resolves.toEqual(settings);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/me/dotfiles');
	});

	it('updates repository configuration with the normal CSRF proof', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = stubFetch(settings);
		const input = { repository: settings.repository, branch: 'main' };
		await expect(updateDotfiles(input)).resolves.toEqual(settings);
		expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/users/me/dotfiles');
		expect(fetchMock.mock.calls[0][1]).toMatchObject({ method: 'PUT' });
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual(input);
		expect(new Headers(fetchMock.mock.calls[0][1]?.headers).get('X-CSRF-Token')).toBe('proof');
	});

	it('uses independent current-user query keys', () => {
		expect(dotfilesKeys.current()).toEqual(['dotfiles', 'current', 'me']);
		expect(dotfilesQueryOptions().queryKey).toEqual(dotfilesKeys.current());
		expect(dotfilesQueryOptions('alice').queryKey).toEqual([
			'dotfiles',
			'current',
			'alice',
		]);
	});
});
