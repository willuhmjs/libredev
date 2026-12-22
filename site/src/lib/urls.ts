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
	/** Mint a one-time session key on click for an allowed external handler. */
	mintToken?: () => Promise<string>;
	/** Deployment URL that must match the handler's `url` query parameter. */
	deploymentUrl?: string;
	/** Custom-protocol handler origins and paths eligible for token substitution. */
	tokenHandlerAllowlist?: readonly string[];
}

function handlerKey(rawUrl: string): string | null {
	try {
		const url = new URL(rawUrl);
		return `${url.protocol}//${url.host}${url.pathname}`;
	} catch {
		return null;
	}
}

function sameUrl(left: string, right: string): boolean {
	try {
		return new URL(left).href === new URL(right).href;
	} catch {
		return left === right;
	}
}

async function externalAppHref(rawUrl: string, options: AppLinkOptions): Promise<string> {
	if (!rawUrl.includes('$SESSION_TOKEN') || !options.mintToken) return rawUrl;

	let url: URL;
	try {
		url = new URL(rawUrl);
	} catch {
		return rawUrl;
	}
	if (url.protocol === 'http:' || url.protocol === 'https:') return rawUrl;

	const key = handlerKey(rawUrl);
	const allowed = (options.tokenHandlerAllowlist ?? []).some(
		(candidate) => handlerKey(candidate) === key
	);
	if (!key || !allowed || !options.deploymentUrl) return rawUrl;
	const target = url.searchParams.get('url');
	if (!target || !sameUrl(target, options.deploymentUrl)) return rawUrl;

	return rawUrl.replaceAll('$SESSION_TOKEN', await options.mintToken());
}

/** Build an app link using the spec 09 command, wildcard, and path rules. */
export async function getAppHref(
	app: App,
	workspace: Pick<Workspace, 'name' | 'owner_name'>,
	agent: string,
	options: AppLinkOptions = {}
): Promise<string> {
	const ref: WorkspaceRef = { owner: workspace.owner_name, workspace: workspace.name, agent };

	if (app.command) {
		return terminalHref(ref, { app: app.slug });
	}

	if (app.external && app.url) {
		return externalAppHref(app.url, options);
	}

	if (app.subdomain && options.wildcardHostname) {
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
