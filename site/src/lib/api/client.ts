/**
 * Thin typed fetch client for the libredev control plane at /api/v1.
 *
 * - Session cookie (`__Host-libredev_session_token`) rides via
 *   credentials: "include"; nothing else is stored client-side.
 * - Mutating requests repeat the readable `libredev_csrf` cookie in
 *   `X-CSRF-Token` as the double-submit proof.
 * - Errors render the spec-17 envelope:
 *   `{ message, detail?, validations?, code, request_id }`.
 */

export const API_BASE = '/api/v1';

export interface Validation {
	field: string;
	detail: string;
}

/**
 * Step-up challenge carried by a `428 Precondition Required` envelope
 * (spec 10, "Step-up"): the caller must replay the request with a first
 * factor at most `max_age_secs` old.
 */
export interface StepUpChallenge {
	reason: string;
	methods: string[];
	max_age_secs: number;
}

export interface ApiErrorBody {
	message: string;
	detail?: string;
	code?: string;
	request_id?: string;
	validations?: Validation[];
	challenge?: StepUpChallenge;
}

export class ApiError extends Error {
	readonly status: number;
	readonly code?: string;
	readonly detail?: string;
	readonly requestId?: string;
	readonly validations?: Validation[];
	readonly challenge?: StepUpChallenge;

	constructor(status: number, body: ApiErrorBody, fallbackRequestId?: string) {
		super(body?.message ?? `Request failed with status ${status}`);
		this.name = 'ApiError';
		this.status = status;
		this.code = body?.code;
		this.detail = body?.detail;
		this.requestId = body?.request_id ?? fallbackRequestId;
		this.validations = body?.validations;
		this.challenge = body?.challenge;
	}
}

type Fetch = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface RequestOptions {
	method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
	body?: unknown;
	signal?: AbortSignal;
	/** Skip the CSRF header for a public endpoint that does not require it. */
	noCsrf?: boolean;
	fetch?: Fetch;
}

const SAFE_METHODS = new Set(['GET', 'HEAD']);
const CSRF_COOKIE = 'libredev_csrf';
const CSRF_HEADER = 'X-CSRF-Token';
const CSRF_EXEMPT_POST_PATHS = new Set([
	'/bootstrap',
	// Mirrors the server's CSRF_EXEMPT_PATHS for public recovery routes.
	'/auth/otp/request',
	'/auth/otp/change-password',
	// Usernameless passkey login runs before any session exists; the server
	// exempts these exact paths too.
	'/auth/passkey/begin',
	'/auth/passkey/finish',
]);
// `/auth/session` is deliberately NOT exempt: a logged-in visitor can POST
// it (step-up password re-entry), and then the request rides the session
// cookie, which the server guard treats as cookie authentication. The
// login calls send the proof whenever a CSRF cookie exists.

function readCsrfCookie(): string | null {
	if (typeof document === 'undefined') return null;
	for (const part of document.cookie.split(';')) {
		const separator = part.indexOf('=');
		if (separator === -1 || part.slice(0, separator).trim() !== CSRF_COOKIE) continue;
		const value = part.slice(separator + 1).trim();
		try {
			return decodeURIComponent(value);
		} catch {
			return value;
		}
	}
	return null;
}

function csrfProof(): string {
	const token = readCsrfCookie();
	if (!token) {
		throw new ApiError(0, {
			message: 'Could not read the CSRF token from the libredev_csrf cookie',
			code: 'CSRF_TOKEN_MISSING',
		});
	}
	return token;
}

/**
 * Whether a double-submit proof is available. The guard only demands it
 * when the request rides a session or pending-MFA cookie, and both cookie
 * types ship with a readable `libredev_csrf` proof; flows still probe this
 * first so a cookieless caller (pre-login, CSP reports) posts cleanly.
 */
export function hasCsrfProof(): boolean {
	return readCsrfCookie() !== null;
}

export async function api<T>(path: string, options: RequestOptions = {}): Promise<T> {
	const { method = 'GET', body, signal, noCsrf = false } = options;
	const doFetch: Fetch = options.fetch ?? globalThis.fetch;

	const headers = new Headers();
	if (body !== undefined) headers.set('Content-Type', 'application/json');

	const exemptPost = method === 'POST' && CSRF_EXEMPT_POST_PATHS.has(path);
	if (!noCsrf && !exemptPost && !SAFE_METHODS.has(method)) {
		headers.set(CSRF_HEADER, csrfProof());
	}

	let res: Response;
	try {
		res = await doFetch(`${API_BASE}${path}`, {
			method,
			headers,
			body: body !== undefined ? JSON.stringify(body) : undefined,
			credentials: 'include',
			signal,
		});
	} catch (cause) {
		if (cause instanceof Error && cause.name === 'AbortError') throw cause;
		throw new ApiError(0, { message: 'Could not reach the libredev server' }, undefined);
	}

	return asResult(res);
}

/**
 * POST a `multipart/form-data` upload (template archives) with the same
 * session, CSRF, and error-envelope semantics as `api`. The Content-Type is
 * left to fetch so the multipart boundary is generated.
 */
export async function apiMultipart<T>(path: string, form: FormData): Promise<T> {
	const headers = new Headers();
	headers.set(CSRF_HEADER, csrfProof());
	let res: Response;
	try {
		res = await globalThis.fetch(`${API_BASE}${path}`, {
			method: 'POST',
			headers,
			body: form,
			credentials: 'include',
		});
	} catch {
		throw new ApiError(0, { message: 'Could not reach the libredev server' }, undefined);
	}
	return asResult(res);
}

async function asResult<T>(res: Response): Promise<T> {
	if (!res.ok) {
		let errBody: ApiErrorBody = { message: res.statusText };
		try {
			errBody = (await res.json()) as ApiErrorBody;
		} catch {
			// Non-JSON error body.
		}
		throw new ApiError(res.status, errBody, res.headers.get('X-Libredev-Request-Id') ?? undefined);
	}

	if (res.status === 204) return undefined as T;
	const text = await res.text();
	return (text ? JSON.parse(text) : undefined) as T;
}
