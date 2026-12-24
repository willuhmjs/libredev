import type { App } from './api/types.gen';
import type { AppLinkOptions } from './urls';

/**
 * Pure workspace-app launch state helpers (spec 09 link rules, spec 16
 * health vocabulary). The Svelte pages stay thin: every decision that can
 * go wrong (health, liveness, subdomain vs path entry) is decided here and
 * unit-tested without a browser.
 */

/** Deployment entry points that make an app reachable (spec 22 §3.7). */
export interface AppEntryPoints {
	/** Wildcard zone (`*.x` normalized to `x`); empty means no subdomain entry. */
	wildcardHostname?: string;
	/**
	 * Base URL the control plane serves path apps from, when path apps are
	 * enabled (the `/regions` `path_app_url`). Empty or missing means the
	 * dashboard route is NOT proxied and path apps cannot be embedded.
	 */
	pathAppUrl?: string;
	/** Custom token handlers explicitly allowed by the deployment. */
	tokenHandlerAllowlist?: readonly string[];
}

/**
 * Build the options used by `getAppHref` from deployment entry points. The
 * allow-list is always present (empty by default), and token minting is only
 * attached to an external subdomain app with an explicit host-mint callback.
 */
export function buildAppLinkOptions(
	app: Pick<App, 'external' | 'subdomain' | 'subdomain_name'>,
	entry: AppEntryPoints,
	mintHostToken?: (host: string) => Promise<string>
): AppLinkOptions {
	const wildcard = entry.wildcardHostname?.replace(/^\*\./, '') ?? '';
	const options: AppLinkOptions = {
		...(wildcard ? { wildcardHostname: wildcard } : {}),
		tokenHandlerAllowlist: entry.tokenHandlerAllowlist ?? [],
	};
	if (app.external && app.subdomain && wildcard && app.subdomain_name && mintHostToken) {
		const host = `${app.subdomain_name}.${wildcard}`;
		options.mintToken = async () => mintHostToken(host);
		options.deploymentUrl = `https://${host}/`;
	}
	return options;
}

export type AppHealthView = 'available' | 'initializing' | 'unhealthy' | 'disabled';

/** Tile tone for an app's declared health plus agent liveness. Apps without
 * a healthcheck report `disabled` — that means "nothing is probing me", not
 * "I am down": with a live agent the tile is available. */
export function appHealthView(app: Pick<App, 'health'>, agentLive: boolean): AppHealthView {
	switch (app.health) {
		case 'healthy':
			return 'available';
		case 'initializing':
			return agentLive ? 'initializing' : 'unhealthy';
		case 'unhealthy':
			return 'unhealthy';
		default:
			// `disabled` (and unknown values from newer builds).
			return agentLive ? 'available' : 'unhealthy';
	}
}

export const APP_HEALTH_LABEL: Record<AppHealthView, string> = {
	available: 'Healthy',
	initializing: 'Starting up',
	unhealthy: 'Unhealthy',
	disabled: 'No healthcheck',
};

/** Dot classes matching the dashboard's status tones (`ld-status--*`). */
export function appHealthDotClass(view: AppHealthView): string {
	switch (view) {
		case 'available':
			return 'ld-status--running';
		case 'initializing':
			return 'ld-status--starting';
		case 'unhealthy':
			return 'ld-status--failed';
		default:
			return 'text-content-muted';
	}
}

/** Tooltip text for an app tile: the declared tooltip plus the health line. */
export function appTileTitle(app: Pick<App, 'tooltip' | 'health'>, agentLive: boolean): string {
	const view = appHealthView(app, agentLive);
	const health = app.health === 'disabled' && agentLive ? undefined : APP_HEALTH_LABEL[view];
	return [app.tooltip, health].filter((part) => part && part.length > 0).join(' — ');
}

/** One rendered run of app tiles: either ungrouped (`group` undefined) or
 * one declared `group` label. Order is the server's (display_order first). */
export interface AppTileGroup {
	group: string | undefined;
	apps: App[];
}

/** Group consecutive same-`group` apps in declaration order (the server
 * already sorts by display_order). Non-adjacent repeats intentionally stay
 * separate runs: declaration order is the source of truth. */
export function groupAppTiles(apps: readonly App[]): AppTileGroup[] {
	const groups: AppTileGroup[] = [];
	for (const app of apps) {
		// The server stores groups as `NULLIF(group, '')`; defend against
		// an empty string arriving from an older payload.
		const group = app.group ? app.group : undefined;
		const last = groups[groups.length - 1];
		if (last && last.group === group) last.apps.push(app);
		else groups.push({ group, apps: [app] });
	}
	return groups;
}

/** True when the agent has connected and has not disconnected. Mirrors the
 * server's `agent_live` predicate on the app rows. */
export function agentIsLive(agent: {
	first_connected_at?: string | null;
	disconnected_at?: string | null;
}): boolean {
	return Boolean(agent.first_connected_at) && !agent.disconnected_at;
}

export type AppEmbedResolution =
	/** Embed the app at this absolute URL inside the slim-window iframe. */
	| { state: 'ready'; src: string }
	/** The workspace agent is not connected; show the offline panel. */
	| { state: 'offline' }
	/** The app cannot be embedded at all (no entry point, or not proxied). */
	| { state: 'unavailable'; reason: string };

/** The `{owner}/{workspace}.{agent}/apps/{slug}` path identity shape the
 * proxy and the auth-redirect hop both speak (spec 22 §3.7). */
export function appPathIdentity(
	owner: string,
	workspace: string,
	agent: string,
	slug: string
): string {
	return `/@${owner}/${workspace}.${agent}/apps/${slug}/`;
}

function appAuthRedirectSrc(identityHost: string, redirectUri: string): string {
	const search = new URLSearchParams({
		host: identityHost,
		redirect_uri: redirectUri,
		mode: 'query',
	});
	return `/api/v1/apps/auth-redirect?${search.toString()}`;
}

/**
 * Resolve the iframe source for the slim-window embed route.
 *
 * Precedence (spec 09): a subdomain app rides the wildcard zone when the
 * deployment has one and the server computed `subdomain_name`; everything
 * else rides the path identity, which is only proxied while path apps are
 * enabled. The returned src is the API-origin auth-redirect hop, so the
 * first iframe load mints the single-use, host-bound sign-in token
 * server-side (click-time minting) and lands on the app with the grant
 * cookie set — no token ever sits in the dashboard's own state.
 * A command app never embeds (it belongs to the terminal).
 */
export function resolveAppEmbedSrc(
	app: App,
	entry: AppEntryPoints,
	options: {
		agentLive: boolean;
		owner: string;
		workspace: string;
		agent: string;
		/** Dashboard origin (absolute) used to build the auth-redirect target. */
		origin: string;
	}
): AppEmbedResolution {
	if (app.command) {
		return { state: 'unavailable', reason: 'Command apps open in the terminal, not an iframe.' };
	}
	if (!options.agentLive) return { state: 'offline' };
	const wildcard = entry.wildcardHostname?.replace(/^\*\./, '') ?? '';
	if (app.subdomain) {
		if (!wildcard || !app.subdomain_name) {
			return {
				state: 'unavailable',
				reason: wildcard
					? 'The server did not compute a subdomain name for this app.'
					: 'This deployment has no wildcard domain for subdomain apps.',
			};
		}
		const host = `${app.subdomain_name}.${wildcard}`;
		return { state: 'ready', src: appAuthRedirectSrc(host, `https://${host}/`) };
	}
	const base = entry.pathAppUrl?.replace(/\/+$/, '') ?? '';
	if (!base) {
		return {
			state: 'unavailable',
			reason: 'Path-based app access is disabled on this deployment.',
		};
	}
	const identity = appPathIdentity(options.owner, options.workspace, options.agent, app.slug);
	let pathHost = base;
	let pathTarget = `${base}${identity}`;
	try {
		// The auth-redirect identity host is `{origin-host}/@owner/...` and
		// the hop must live on the origin serving the path (spec 09).
		const baseOrigin = new URL(base).origin;
		pathHost = `${baseOrigin}${identity.slice(0, -1)}`;
		pathTarget = `${baseOrigin}${identity}`;
	} catch {
		// A relative path base embeds without the mint hop.
		return { state: 'ready', src: pathTarget };
	}
	return { state: 'ready', src: appAuthRedirectSrc(pathHost, pathTarget) };
}
