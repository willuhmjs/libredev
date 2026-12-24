import { describe, expect, it, vi } from 'vitest';

// The query barrel pulls Svelte runtime pieces that are not loadable in the
// node test environment; these tests only need the identity helpers.
vi.mock('@tanstack/svelte-query', () => ({ queryOptions: (options: unknown) => options }));

const { oauth2Keys, oauth2SettingsQueryOptions, updateOAuth2SettingsMutationOptions } =
	await import('./oauth2');

describe('oauth2 provider settings query contract', () => {
	it('keys the switch document under the oauth2 cache namespace', () => {
		expect(oauth2Keys.settings).toEqual(['oauth2', 'settings']);
		expect(oauth2Keys.settings).toContain(oauth2Keys.all[0]);
	});

	it('queries the settings route without retry storms', () => {
		const options = oauth2SettingsQueryOptions();
		expect(options.queryKey).toEqual(oauth2Keys.settings);
		expect(typeof options.queryFn).toBe('function');
		expect(options.retry).toBe(0);
	});

	it('sends the full switch pair through the mutation', () => {
		const options = updateOAuth2SettingsMutationOptions();
		expect(options.mutationKey).toEqual(['oauth2', 'update-settings']);
		expect(typeof options.mutationFn).toBe('function');
	});
});
