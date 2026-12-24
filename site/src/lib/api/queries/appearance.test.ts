import { afterEach, describe, expect, it, vi } from 'vitest';

// The query barrel includes Svelte components that are not loadable in the
// node test environment; these tests only need its options identity helper.
vi.mock('@tanstack/svelte-query', () => ({ queryOptions: (options: unknown) => options }));

const { appearanceQueryKey, appearanceQueryOptions, saveAppearance } =
	await import('./directories');

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

afterEach(() => {
	vi.unstubAllGlobals();
});

describe('appearance API contract', () => {
	it('puts both saved choices to the owner endpoint', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const fetchMock = vi.fn<Fetch>(
			async () =>
				new Response(JSON.stringify({ theme_option: 'dark', terminal_font: 'fira-code' }), {
					status: 200,
					headers: { 'Content-Type': 'application/json' },
				})
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(
			saveAppearance({ theme_option: 'dark', terminal_font: 'fira-code' })
		).resolves.toEqual({ theme_option: 'dark', terminal_font: 'fira-code' });
		const [url, init] = fetchMock.mock.calls[0];
		expect(String(url)).toBe('/api/v1/users/me/appearance');
		expect(init?.method).toBe('PUT');
		expect(JSON.parse(String(init?.body))).toEqual({
			theme_option: 'dark',
			terminal_font: 'fira-code',
		});
	});

	it('scopes the shared cache to the signed-in owner', () => {
		expect(appearanceQueryKey('user-1')).toEqual(['appearance', 'user-1']);
		expect(appearanceQueryKey('user-2')).not.toEqual(appearanceQueryKey('user-1'));
		expect(appearanceQueryOptions('user-1').enabled).toBe(true);
		expect(appearanceQueryOptions().enabled).toBe(false);
	});

	it('passes the additive accessibility fields through unchanged', async () => {
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		const response = {
			theme_option: 'system',
			terminal_font: 'jetbrains-mono',
			theme_mode: 'sync',
			theme_light: 'solarized-light',
			theme_dark: 'high-contrast-dark',
			terminal_font_size: null,
		};
		const fetchMock = vi.fn<Fetch>(
			async () =>
				new Response(JSON.stringify(response), {
					status: 200,
					headers: { 'Content-Type': 'application/json' },
				})
		);
		vi.stubGlobal('fetch', fetchMock);

		await expect(
			saveAppearance({
				theme_mode: 'sync',
				theme_light: 'solarized-light',
				theme_dark: 'high-contrast-dark',
				terminal_font_size: null,
			})
		).resolves.toEqual(response);
		// The sparse body carries exactly the named fields; the explicit
		// null stays to clear an unset size, and omitted fields are absent.
		expect(JSON.parse(String(fetchMock.mock.calls[0][1]?.body))).toEqual({
			theme_mode: 'sync',
			theme_light: 'solarized-light',
			theme_dark: 'high-contrast-dark',
			terminal_font_size: null,
		});
	});
});
