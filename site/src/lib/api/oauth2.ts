/**
 * OAuth2 provider administration: the two deployment switches that gate the
 * provider surface (`GET/PUT /oauth2/settings`). Reads answer for any
 * authenticated caller; writes require the site-scoped `deployment` update
 * grant. Both switches default to off server-side; the settings route itself
 * is always mounted so an operator can turn the provider on from a fresh
 * deployment.
 */

import { api } from './client';

/** The two provider switches (`oauth2::settings::OAuth2ProviderSettings`). */
export interface OAuth2ProviderSettings {
	/** Master switch for the protocol, management, and discovery trees. */
	enable: boolean;
	/** Admission for `POST /oauth2/register` while the provider is enabled. */
	allow_dynamic_registration: boolean;
}

/** `GET /oauth2/settings`: the current switches (all-off when unset). */
export function getOAuth2ProviderSettings(): Promise<OAuth2ProviderSettings> {
	return api<OAuth2ProviderSettings>('/oauth2/settings');
}

/**
 * `PUT /oauth2/settings`: replace both switches in one write. The server
 * stores them as a single document, so a half-flip cannot leave
 * registration on with the provider off.
 */
export function updateOAuth2ProviderSettings(
	settings: OAuth2ProviderSettings
): Promise<OAuth2ProviderSettings> {
	return api<OAuth2ProviderSettings>('/oauth2/settings', {
		method: 'PUT',
		body: settings,
	});
}
