import type { App, Workspace } from './api/types.gen';

/**
 * F6 (spec 31) URL grammar, spec 22 §3.7, spec 12 "/proxy not a route":
 * the frontend only builds links; the server serves app traffic.
 *
 * Canonical shapes:
 *   workspace detail   /@{owner}/{workspace}
 *   with agent suffix  /@{owner}/{workspace}.{agent}
 *   build              /@{owner}/{workspace}/builds/{num}
 *   terminal           /@{owner}/{workspace}.{agent}/terminal
 *   path app           /@{owner}/{workspace}.{agent}/apps/{slug}/ (trailing slash)
 */

export interface WorkspaceRef {
	owner: string;
	workspace: string;
	agent?: string;
}

export interface WorkspaceSegment {
	name: string;
	agent?: string;
}

/** Split a `{workspace}.{agent}` segment (spec 09 deep links). */
export function parseWorkspaceSegment(segment: string): WorkspaceSegment {
	const dot = segment.indexOf('.');
	if (dot === -1) return { name: segment };
	return { name: segment.slice(0, dot), agent: segment.slice(dot + 1) || undefined };
}

/** Inverse of parseWorkspaceSegment. */
export function formatWorkspaceSegment(seg: WorkspaceSegment): string {
	return seg.agent ? `${seg.name}.${seg.agent}` : seg.name;
}

export function workspaceHref(ref: WorkspaceRef): `/${string}` {
	return `/@${ref.owner}/${formatWorkspaceSegment({ name: ref.workspace, agent: ref.agent })}`;
}

export function buildHref(ref: WorkspaceRef, buildNum: number): `/${string}` {
	return `${workspaceHref({ ...ref, agent: undefined })}/builds/${buildNum}`;
}

export function terminalHref(
	ref: WorkspaceRef,
	opts?: { app?: string; command?: string }
): `/${string}` {
	const search = new URLSearchParams();
	if (opts?.app) search.set('app', opts.app);
	if (opts?.command) search.set('command', opts.command);
	const qs = search.toString();
	return `${workspaceHref(ref)}/terminal${qs ? `?${qs}` : ''}`;
}

export function appsHref(ref: WorkspaceRef, slug: string): `/${string}` {
	return `${workspaceHref(ref)}/apps/${slug}/`;
}

/** Open the workspace through VS Code Remote SSH and the libredev SSH config. */
export function vscodeDesktopHref(ref: WorkspaceRef): string {
	const target = ref.agent ? `${ref.agent}.${ref.workspace}.${ref.owner}` : ref.workspace;
	return `vscode-remote://ssh-remote+libredev-${target}/home/coder/workspace`;
}

/** All builds of a workspace (history lives on the workspace detail page). */
export function buildsHref(ref: WorkspaceRef): `/${string}` {
	return `${workspaceHref({ ...ref, agent: undefined })}/builds`;
}

/** Directory route for one user (username or id; spec 12 `/users/[user]`). */
export function userHref(identifier: string): `/${string}` {
	return `/users/${encodeURIComponent(identifier)}`;
}

/** Inbox page route (spec 14; the bell and the nav both point here). */
export const NOTIFICATIONS_HREF: `/${string}` = '/notifications';

export interface AppLinkOptions {
	/** Deployment wildcard hostname; enables subdomain app URLs. */
	wildcardHostname?: string;
	/**
	 * Mint a click-time token for the link. The dashboard supplies a
	 * per-app closure backed by `POST /api/v1/apps/host-token`, which
	 * re-checks sharing and the workspace `connect` gate before signing;
	 * it is used for an allowed external handler's `$SESSION_TOKEN`.
	 */
	mintToken?: () => Promise<string>;
	/**
	 * URL the handler must name in its `url` query parameter (the app's
	 * own resolved target); a handler pointing elsewhere never receives
	 * the minted token.
	 */
	deploymentUrl?: string;
	/** Custom-protocol handler origins and paths eligible for token substitution. */
	tokenHandlerAllowlist?: readonly string[];
}

const SESSION_TOKEN_PLACEHOLDER = '$SESSION_TOKEN';

interface HandlerKey {
	origin: string;
	path: string;
}

function hasControlCharacter(value: string): boolean {
	for (const character of value) {
		const code = character.charCodeAt(0);
		if (code <= 0x1f || code === 0x7f) return true;
	}
	return false;
}

function hasUserinfo(rawUrl: string): boolean {
	const schemeEnd = rawUrl.indexOf('://');
	if (schemeEnd === -1) return false;
	const authority = rawUrl.slice(schemeEnd + 3).split(/[/?#]/, 1)[0];
	return authority.includes('@') || authority.includes('%');
}

function parseUrl(rawUrl: string): URL | null {
	if (hasControlCharacter(rawUrl)) return null;
	try {
		return new URL(rawUrl);
	} catch {
		return null;
	}
}

function isAscii(value: string): boolean {
	for (const character of value) {
		if (character.charCodeAt(0) > 0x7f) return false;
	}
	return true;
}

function originKey(url: URL): string {
	return `${url.protocol}//${url.host}`.toLowerCase();
}

function handlerKey(rawUrl: string): HandlerKey | null {
	const url = parseUrl(rawUrl);
	if (
		!url ||
		!url.host ||
		!isAscii(url.hostname) ||
		hasUserinfo(rawUrl) ||
		url.username ||
		url.password ||
		url.pathname.includes('%')
	) {
		return null;
	}
	return {
		origin: originKey(url),
		path: url.pathname === '/' ? '' : url.pathname,
	};
}

function candidateKey(rawUrl: string): HandlerKey | null {
	const url = parseUrl(rawUrl);
	if (
		!url ||
		url.protocol === 'http:' ||
		url.protocol === 'https:' ||
		!url.hostname ||
		!isAscii(url.hostname) ||
		hasUserinfo(rawUrl) ||
		url.search ||
		url.hash ||
		rawUrl.includes('?') ||
		rawUrl.includes('#')
	) {
		return null;
	}
	return handlerKey(rawUrl);
}

function deploymentOrigin(rawUrl: string): string | null {
	const url = parseUrl(rawUrl);
	if (
		!url ||
		(url.protocol !== 'http:' && url.protocol !== 'https:') ||
		!url.host ||
		!isAscii(url.hostname) ||
		hasUserinfo(rawUrl) ||
		url.username ||
		url.password ||
		url.search ||
		url.hash ||
		(url.pathname !== '/' && url.pathname !== '')
	) {
		return null;
	}
	return originKey(url);
}

function hasUnsafeQueryEncoding(rawUrl: string): boolean {
	const queryStart = rawUrl.indexOf('?');
	if (queryStart === -1 || rawUrl.includes('#')) return true;
	const query = rawUrl.slice(queryStart + 1);
	for (let index = 0; index < query.length; index += 1) {
		if (query[index] !== '%') continue;
		if (!/^[0-9a-fA-F]{2}$/.test(query.slice(index + 1, index + 3))) return true;
		if (query.slice(index, index + 3).toLowerCase() === '%25') return true;
		index += 2;
	}
	return query.split('&').some((entry) => entry.split('=', 1)[0].includes('%'));
}

function handlerMatches(candidate: string, rawUrl: string): boolean {
	const allowed = candidateKey(candidate);
	const actual = handlerKey(rawUrl);
	if (!allowed || !actual || allowed.origin !== actual.origin) return false;
	// An origin-only entry covers every path on that exact custom origin;
	// a path entry must match exactly (query parameters are handled separately).
	return allowed.path === '' || allowed.path === actual.path;
}

async function externalAppHref(rawUrl: string, options: AppLinkOptions): Promise<string> {
	if (!rawUrl.includes(SESSION_TOKEN_PLACEHOLDER) || !options.mintToken) return rawUrl;
	if (rawUrl.split(SESSION_TOKEN_PLACEHOLDER).length !== 2) return rawUrl;

	const url = parseUrl(rawUrl);
	if (
		!url ||
		url.protocol === 'http:' ||
		url.protocol === 'https:' ||
		!url.host ||
		!isAscii(url.hostname) ||
		hasUserinfo(rawUrl) ||
		url.username ||
		url.password ||
		url.hash ||
		hasUnsafeQueryEncoding(rawUrl)
	) {
		return rawUrl;
	}

	const tokens = url.searchParams.getAll('token');
	const targets = url.searchParams.getAll('url');
	const rawEntries = rawUrl.slice(rawUrl.indexOf('?') + 1).split('&');
	if (
		tokens.length !== 1 ||
		tokens[0] !== SESSION_TOKEN_PLACEHOLDER ||
		targets.length !== 1 ||
		!rawEntries.includes(`token=${SESSION_TOKEN_PLACEHOLDER}`)
	) {
		return rawUrl;
	}
	const target = targets[0];
	const expectedOrigin = options.deploymentUrl ? deploymentOrigin(options.deploymentUrl) : null;
	const actualOrigin = target.includes('%') ? null : deploymentOrigin(target);
	if (!expectedOrigin || actualOrigin !== expectedOrigin) return rawUrl;

	const allowed = (options.tokenHandlerAllowlist ?? []).some((candidate) =>
		handlerMatches(candidate, rawUrl)
	);
	if (!allowed) return rawUrl;

	return rawUrl.replace(SESSION_TOKEN_PLACEHOLDER, await options.mintToken());
}

/** Build an app link using the spec 09 command, wildcard, and path rules. */
export async function getAppHref(
	app: App,
	workspace: Pick<Workspace, 'name' | 'owner'>,
	agent: string,
	options: AppLinkOptions = {}
): Promise<string> {
	const ref: WorkspaceRef = { owner: workspace.owner.username, workspace: workspace.name, agent };

	if (app.command) {
		return terminalHref(ref, { app: app.slug });
	}

	if (app.external && app.url) {
		return externalAppHref(app.url, options);
	}

	if (app.subdomain) {
		if (!options.wildcardHostname) {
			throw new Error('Subdomain apps require a deployment wildcard hostname');
		}
		if (!app.subdomain_name) {
			throw new Error('Subdomain app is missing the server-precomputed subdomain_name');
		}
		return `https://${app.subdomain_name}.${options.wildcardHostname}/`;
	}

	if (/^\d+s?$/.test(app.slug)) {
		throw new Error('numeric path-port app slugs require a subdomain URL');
	}
	return appsHref(ref, app.slug);
}

export type AppOpenMode = 'tab' | 'window' | 'embed';

/** How the dashboard opens an app link: same-tab navigation, a new browser
 * window, or the slim-window embed route. Command apps always open in the
 * terminal route and external apps always leave the dashboard, regardless
 * of the declared `open_in` (spec 09 link rules).
 *
 * The parameter is structural (not the generated `App` union) and its
 * nullable fields are widened to optional to match the snapshot's optional
 * `command`/`url`: unknown `open_in` values from newer builds must degrade
 * rather than miscompile. */
export function appOpenMode(app: {
	command?: string | null;
	external: boolean;
	url?: string | null;
	open_in: string;
}): AppOpenMode {
	if (app.command) return 'tab';
	if (app.external && app.url) return 'window';
	switch (app.open_in) {
		case 'tab':
			return 'tab';
		case 'window':
			return 'window';
		default:
			// `slim_window` (the default) and unknown values stay embedded.
			return 'embed';
	}
}

/** The slim-window embed route that hosts the app's iframe (spec 12
 * "/proxy not a route": the SPA route only embeds; the server serves). */
export function appEmbedHref(
	app: Pick<App, 'slug'>,
	workspace: Pick<Workspace, 'name' | 'owner'>,
	agent: string
): `/${string}` {
	return appsHref({ owner: workspace.owner.username, workspace: workspace.name, agent }, app.slug);
}

/**
 * The API-origin authorization hop for a proxy-served app URL (spec 09
 * "Reaching apps"). Navigating a click through this URL mints a single-use,
 * host-bound sign-in token server-side; the wildcard proxy consumes
 * `?libredev_token=` itself, sets the grant cookie, and redirects clean.
 * `redirectUri` must be an absolute URL inside the deployment's wildcard
 * zone (or the exact path-identity host when path apps are enabled).
 */
export function appAuthRedirectHref(host: string, redirectUri: string): string {
	const search = new URLSearchParams({ host, redirect_uri: redirectUri, mode: 'query' });
	return `/api/v1/apps/auth-redirect?${search.toString()}`;
}
