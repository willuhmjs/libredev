import { queryOptions, type CreateMutationOptions } from '@tanstack/svelte-query';
import {
	getOAuth2ProviderSettings,
	updateOAuth2ProviderSettings,
	type OAuth2ProviderSettings,
} from '../oauth2';

const ALL = ['oauth2'] as const;

export const oauth2Keys = {
	all: ALL,
	settings: [...ALL, 'settings'] as const,
};

/**
 * The provider switches. Kept fresh-ish (15s): the page is the switch
 * surface, and a stale view of a security gate is worse than one extra GET.
 */
export const oauth2SettingsQueryOptions = () =>
	queryOptions({
		queryKey: oauth2Keys.settings,
		queryFn: getOAuth2ProviderSettings,
		staleTime: 15_000,
		retry: 0,
	});

/** Both switches go up in one write; the body IS the variables. */
export const updateOAuth2SettingsMutationOptions = (): CreateMutationOptions<
	OAuth2ProviderSettings,
	Error,
	OAuth2ProviderSettings
> => ({
	mutationKey: [...oauth2Keys.all, 'update-settings'] as const,
	mutationFn: (settings) => updateOAuth2ProviderSettings(settings),
});
