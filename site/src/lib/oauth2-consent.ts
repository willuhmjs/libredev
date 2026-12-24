export interface OAuth2Consent {
	client_id: string;
	client_name: string;
	client_type: string;
	requested_scopes: string[];
	redirect_uri: string;
	state?: string | null;
}

export interface OAuth2ConsentPayload {
	consent: OAuth2Consent;
	subject: {
		username: string;
		email: string;
	};
}

export type OAuth2Decision = 'approve' | 'deny';

export type ConsentFetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export class OAuth2ConsentError extends Error {
	readonly status: number;
	readonly code?: string;

	constructor(status: number, message: string, code?: string) {
		super(message);
		this.name = 'OAuth2ConsentError';
		this.status = status;
		this.code = code;
	}
}

interface ConsentRequestOptions {
	fetch?: ConsentFetch;
	signal?: AbortSignal;
}

interface ConsentDecisionOptions extends ConsentRequestOptions {
	csrfToken?: string;
}

/** Preserve the original query byte-for-byte when moving between routes. */
function withQuery(path: string, search: string): string {
	if (!search) return path;
	return `${path}${search.startsWith('?') ? search : `?${search}`}`;
}

export function oauth2ConsentPath(search: string): string {
	return withQuery('/oauth2/consent', search);
}

export function oauth2AuthorizePath(search: string): string {
	return withQuery('/oauth2/authorize', search);
}

/** A local return target for the login page after a consent session expires. */
export function oauth2LoginHref(search: string): `/${string}` {
	const returnTo = withQuery('/consent', search);
	return `/login?redirect_uri=${encodeURIComponent(returnTo)}`;
}

/** Read the readable double-submit cookie without storing the session token. */
export function oauth2CsrfToken(cookie?: string): string | null {
	const source = cookie ?? (typeof document === 'undefined' ? '' : document.cookie);
	for (const part of source.split(';')) {
		const separator = part.indexOf('=');
		if (separator === -1 || part.slice(0, separator).trim() !== 'libredev_csrf') continue;
		const value = part.slice(separator + 1).trim();
		try {
			return decodeURIComponent(value);
		} catch {
			return value;
		}
	}
	return null;
}

function record(value: unknown): Record<string, unknown> | null {
	return typeof value === 'object' && value !== null ? (value as Record<string, unknown>) : null;
}

function responseError(response: Response, body: unknown): OAuth2ConsentError {
	const value = record(body);
	const message =
		(typeof value?.error_description === 'string' && value.error_description) ||
		(typeof value?.message === 'string' && value.message) ||
		(typeof value?.error === 'string' && value.error) ||
		`Consent request failed with status ${response.status}`;
	const code =
		typeof value?.code === 'string'
			? value.code
			: typeof value?.error === 'string'
				? value.error
				: undefined;
	return new OAuth2ConsentError(response.status, message, code);
}

async function jsonBody(response: Response): Promise<unknown> {
	const text = await response.text();
	if (!text) return null;
	try {
		return JSON.parse(text) as unknown;
	} catch {
		throw new OAuth2ConsentError(
			response.status,
			'The server returned an invalid consent response.'
		);
	}
}

async function checkedBody(response: Response): Promise<unknown> {
	const body = await jsonBody(response);
	if (!response.ok) throw responseError(response, body);
	return body;
}

export async function loadOAuth2Consent(
	search: string,
	options: ConsentRequestOptions = {}
): Promise<OAuth2ConsentPayload> {
	const doFetch = options.fetch ?? globalThis.fetch;
	const response = await doFetch(oauth2ConsentPath(search), {
		method: 'GET',
		credentials: 'include',
		headers: { Accept: 'application/json' },
		signal: options.signal,
	});
	return (await checkedBody(response)) as OAuth2ConsentPayload;
}

/**
 * Submit a decision with the original query on the URL. The server validates
 * the callback again and returns the validated destination as JSON for this
 * browser client; ordinary API posts still receive a 302.
 */
export async function submitOAuth2Decision(
	search: string,
	decision: OAuth2Decision,
	options: ConsentDecisionOptions = {}
): Promise<string> {
	const csrfToken = options.csrfToken ?? oauth2CsrfToken();
	if (!csrfToken) {
		throw new OAuth2ConsentError(
			0,
			'Could not read the CSRF token from the libredev_csrf cookie',
			'CSRF_TOKEN_MISSING'
		);
	}
	const doFetch = options.fetch ?? globalThis.fetch;
	const body = new URLSearchParams({ approve: decision === 'approve' ? 'true' : 'false' });
	const response = await doFetch(oauth2AuthorizePath(search), {
		method: 'POST',
		credentials: 'include',
		headers: {
			Accept: 'application/json',
			'Content-Type': 'application/x-www-form-urlencoded',
			'X-CSRF-Token': csrfToken,
		},
		body: body.toString(),
		signal: options.signal,
	});
	const responseBody = await jsonBody(response);
	if (response.status === 302) {
		const location = response.headers.get('Location');
		if (location) return location;
	}
	if (!response.ok) throw responseError(response, responseBody);
	const redirect = record(responseBody)?.redirect;
	if (typeof redirect !== 'string' || !redirect) {
		throw new OAuth2ConsentError(
			response.status,
			'The server did not return a consent destination.'
		);
	}
	return redirect;
}
