/**
 * External Git authentication (per-user OAuth links).
 *
 * The REST surface never returns access or refresh tokens to the browser —
 * only link metadata and provider status. Raw tokens are released solely by
 * the host-checked access-token endpoint, which the CLI/agent uses and this
 * module deliberately does not wrap: the site must never see a credential.
 */
import { API_BASE, api } from './client';

/** Provider metadata safe to show to every authenticated user. */
export interface ExternalAuthProvider {
	id: string;
	type: string;
	display_name: string;
	display_icon: string;
	allow_refresh: boolean;
	allow_validate: boolean;
	supports_revocation: boolean;
	code_challenge_methods_supported: string[];
	/** Whether private-repository access is gated on app installations. */
	app_installable: boolean;
	/** Sanitized install/configure landing page ('' when unavailable). */
	app_install_url: string;
}

/** One app installation visible to the linked token (account labels only). */
export interface ExternalAuthAppInstallation {
	id: string;
	slug: string;
	display_name: string;
	configured: boolean;
}

/** Public identity returned by the provider's validation endpoint. */
export interface ExternalAuthUser {
	login: string;
	name: string;
	avatar_url: string;
	profile_url: string;
}

/** Metadata for one encrypted link. Ciphertext and tokens are absent. */
export interface ExternalAuthLink {
	provider_id: string;
	created_at: string;
	updated_at: string;
	has_refresh_token: boolean;
	expires_at: string | null;
	authenticated: boolean;
	validate_error: string;
	provider_username: string;
}

export interface ListExternalAuthResponse {
	providers: ExternalAuthProvider[];
	links: ExternalAuthLink[];
}

export interface ExternalAuthStatus {
	authenticated: boolean;
	display_name: string;
	user: ExternalAuthUser | null;
	expires_at: string | null;
	has_refresh_token: boolean;
	validate_error: string;
	app_installable: boolean;
	app_install_url: string;
	installations: ExternalAuthAppInstallation[];
	installations_truncated: boolean;
	installations_error: string;
}

/** Requirement status for one exact immutable template version. */
export interface TemplateVersionExternalAuth {
	id: string;
	type: string;
	display_name: string;
	display_icon: string;
	authenticate_url: string;
	authenticated: boolean;
	optional: boolean;
	configured: boolean;
	expires_at: string | null;
	validate_error: string;
}

export interface DeleteExternalAuthResponse {
	token_revoked: boolean;
}

/** Where the server sends the browser back to after a callback. */
export const EXTERNAL_AUTH_SETTINGS_PATH = '/@me/settings/external-auth';

export function listExternalAuth(): Promise<ListExternalAuthResponse> {
	return api<ListExternalAuthResponse>('/external-auth');
}

export function getExternalAuthStatus(providerId: string): Promise<ExternalAuthStatus> {
	return api<ExternalAuthStatus>(`/external-auth/${encodeURIComponent(providerId)}`);
}

export function unlinkExternalAuth(providerId: string): Promise<DeleteExternalAuthResponse> {
	return api<DeleteExternalAuthResponse>(`/external-auth/${encodeURIComponent(providerId)}`, {
		method: 'DELETE',
	});
}

export function templateExternalAuth(versionId: string): Promise<TemplateVersionExternalAuth[]> {
	return api<TemplateVersionExternalAuth[]>(
		`/templateversions/${encodeURIComponent(versionId)}/external-auth`
	);
}

/**
 * Full-page navigation target that starts the authorization-code flow. The
 * server 302s to the provider and later back to `redirect` with a sanitized
 * `?provider=&external_auth=` result; codes and state never reach the URL.
 */
export function authorizeRedirectUrl(
	providerId: string,
	redirect: string = EXTERNAL_AUTH_SETTINGS_PATH
): string {
	const path = `/external-auth/${encodeURIComponent(providerId)}/authorize`;
	return redirect
		? `${API_BASE}${path}?redirect=${encodeURIComponent(redirect)}`
		: `${API_BASE}${path}`;
}

export type CallbackOutcome = 'linked' | 'denied' | 'error';

export interface CallbackResult {
	outcome: CallbackOutcome;
	providerId: string;
}

/**
 * Read the post-callback banner parameters from a return URL. Unknown or
 * missing markers yield `null` so a plain page visit renders no banner.
 */
export function parseCallbackParams(params: URLSearchParams): CallbackResult | null {
	const outcome = params.get('external_auth');
	if (outcome !== 'linked' && outcome !== 'denied' && outcome !== 'error') return null;
	return { outcome, providerId: params.get('provider') ?? '' };
}

/**
 * Accept only a plain http(s) URL without userinfo as a rendered install
 * link. Server-provided links are already validated; this guard keeps a
 * confused proxy or hand-assembled payload from turning the "Install app"
 * link into a `javascript:`/credential-bearing target.
 */
export function safeAppInstallUrl(raw: string | undefined | null): string {
	if (!raw) return '';
	try {
		const url = new URL(raw);
		if (url.protocol !== 'https:' && url.protocol !== 'http:') return '';
		if (url.username || url.password) return '';
		return url.href;
	} catch {
		return '';
	}
}
