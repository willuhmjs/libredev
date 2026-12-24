import { ApiError } from './api/client';
import type { HealthcheckBody, RegisterBody, UpdateBody } from './api/apps';
import type { App, AppOpenIn, AppSharingLevel, JsonValue } from './api/types.gen';

/** The slug grammar and 12-byte DNS-label budget enforced by the server. */
export const APP_SLUG_PATTERN = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;
export const APP_SLUG_MAX_LENGTH = 12;

export const APP_SHARING_LEVELS = ['owner', 'authenticated', 'organization', 'public'] as const;
export type EditableAppSharingLevel = (typeof APP_SHARING_LEVELS)[number];

export const APP_OPEN_IN_VALUES = ['slim_window', 'tab', 'window'] as const;
export type EditableAppOpenIn = (typeof APP_OPEN_IN_VALUES)[number];

export type AppEnablementDraft = 'unchanged' | 'enabled' | 'disabled';

export interface HealthcheckDraft {
	enabled: boolean;
	url: string;
	intervalMs: string;
	threshold: string;
}

/** Browser-only create draft. Wire names are added by `buildAppRegistration`. */
export interface CreateAppDraft {
	slug: string;
	displayName: string;
	icon: string;
	command: string;
	url: string;
	external: boolean;
	subdomain: boolean;
	healthcheck: HealthcheckDraft;
	/** JSON text; the server never returns these header values. */
	headers: string;
	tooltip: string;
	hidden: boolean;
	openIn: EditableAppOpenIn;
}

/** Browser-only edit draft. Unknown wire enum values remain visible but cannot be written. */
export interface UpdateAppDraft {
	displayName: string;
	icon: string;
	shareLevel: AppSharingLevel;
	healthcheck: HealthcheckDraft;
	openIn: AppOpenIn;
	hidden: boolean;
	tooltip: string;
	group: string;
	/**
	 * The response has health, not a separate enabled column. Keeping this as
	 * a three-state action avoids guessing whether `disabled` means no
	 * healthcheck or an explicit disable.
	 */
	enablement: AppEnablementDraft;
}

export function emptyHealthcheckDraft(): HealthcheckDraft {
	return { enabled: false, url: '', intervalMs: '60000', threshold: '1' };
}

export function emptyCreateAppDraft(): CreateAppDraft {
	return {
		slug: '',
		displayName: '',
		icon: '',
		command: '',
		url: '',
		external: false,
		subdomain: false,
		healthcheck: emptyHealthcheckDraft(),
		headers: '',
		tooltip: '',
		hidden: false,
		openIn: 'slim_window',
	};
}

export function emptyUpdateAppDraft(): UpdateAppDraft {
	return {
		displayName: '',
		icon: '',
		shareLevel: 'owner',
		healthcheck: emptyHealthcheckDraft(),
		openIn: 'slim_window',
		hidden: false,
		tooltip: '',
		group: '',
		enablement: 'unchanged',
	};
}

export function draftForApp(app: App): UpdateAppDraft {
	return {
		displayName: app.display_name,
		icon: app.icon,
		shareLevel: app.sharing_level,
		healthcheck: {
			enabled: Boolean(app.healthcheck),
			url: app.healthcheck?.url ?? '',
			intervalMs: String(app.healthcheck?.interval_ms ?? 60_000),
			threshold: String(app.healthcheck?.threshold ?? 1),
		},
		openIn: app.open_in,
		hidden: app.hidden,
		tooltip: app.tooltip,
		group: app.group ?? '',
		enablement: 'unchanged',
	};
}

/** Only an explicit Update denial is read-only; older list responses may omit the hint. */
export function canManageWorkspaceApps(canUpdate: boolean | undefined): boolean {
	return canUpdate !== false;
}

export function isEditableAppSharingLevel(
	value: AppSharingLevel | string
): value is EditableAppSharingLevel {
	return (APP_SHARING_LEVELS as readonly string[]).includes(value);
}

export function isEditableAppOpenIn(value: AppOpenIn | string): value is EditableAppOpenIn {
	return (APP_OPEN_IN_VALUES as readonly string[]).includes(value);
}

export function validateAppSlug(slug: string): string | null {
	if (
		slug.length === 0 ||
		slug.length > APP_SLUG_MAX_LENGTH ||
		!APP_SLUG_PATTERN.test(slug)
	) {
		return 'Slug must be 1-12 lowercase letters, digits, or “-”, starting and ending with a letter or digit.';
	}
	return null;
}

function positiveInteger(value: string, label: string): number | undefined {
	const trimmed = value.trim();
	if (!trimmed) return undefined;
	if (!/^\d+$/.test(trimmed)) {
		throw new Error(`${label} must be a positive whole number.`);
	}
	const parsed = Number(trimmed);
	if (!Number.isSafeInteger(parsed) || parsed < 1) {
		throw new Error(`${label} must be a positive whole number.`);
	}
	return parsed;
}

function healthcheckBody(draft: HealthcheckDraft): HealthcheckBody | null {
	if (!draft.enabled) return null;
	const url = draft.url.trim();
	if (!url) throw new Error('Healthcheck URL is required when healthchecking is enabled.');
	const intervalMs = positiveInteger(draft.intervalMs, 'Healthcheck interval');
	const threshold = positiveInteger(draft.threshold, 'Healthcheck threshold');
	return {
		url,
		...(intervalMs === undefined ? {} : { interval_ms: intervalMs }),
		...(threshold === undefined ? {} : { threshold }),
	};
}

function headersValue(text: string): JsonValue | undefined {
	if (!text.trim()) return undefined;
	let value: unknown;
	try {
		value = JSON.parse(text);
	} catch {
		throw new Error('Headers must be valid JSON.');
	}
	if (typeof value !== 'object' || value === null || Array.isArray(value)) {
		throw new Error('Headers must be a JSON object.');
	}
	return value as JsonValue;
}

/**
 * Build the exact registration document. Sharing, grouping, and enablement
 * are update-only fields and are never smuggled into this agent declaration.
 */
export function buildAppRegistration(draft: CreateAppDraft): RegisterBody {
	const slug = draft.slug.trim();
	const invalidSlug = validateAppSlug(slug);
	if (invalidSlug) throw new Error(invalidSlug);
	const healthcheck = healthcheckBody(draft.healthcheck);
	const headers = headersValue(draft.headers);
	return {
		slug,
		...(draft.displayName.trim() ? { display_name: draft.displayName.trim() } : {}),
		...(draft.icon.trim() ? { icon: draft.icon.trim() } : {}),
		...(draft.command.trim() ? { command: draft.command.trim() } : {}),
		...(draft.url.trim() ? { url: draft.url.trim() } : {}),
		external: draft.external,
		subdomain: draft.subdomain,
		...(healthcheck ? { healthcheck } : {}),
		...(headers === undefined ? {} : { headers }),
		...(draft.tooltip.trim() ? { tooltip: draft.tooltip.trim() } : {}),
		hidden: draft.hidden,
		open_in: draft.openIn,
	};
}

/** Alias with a CRUD-oriented name for callers and tests. */
export const buildAppCreate = buildAppRegistration;

/**
 * Diff an edit draft against the detail response. Omission means unchanged;
 * clearing a group is the one intentional explicit `null` in this UI.
 */
export function buildAppUpdate(app: App, draft: UpdateAppDraft): UpdateBody {
	const body: UpdateBody = {};
	if (draft.displayName !== app.display_name) body.display_name = draft.displayName;
	if (draft.icon !== app.icon) body.icon = draft.icon;

	if (draft.shareLevel !== app.sharing_level) {
		if (!isEditableAppSharingLevel(draft.shareLevel)) {
			throw new Error('Sharing level must be owner, authenticated, organization, or public.');
		}
		body.share_level = draft.shareLevel;
	}

	const nextHealthcheck = healthcheckBody(draft.healthcheck);
	if (nextHealthcheck) {
		const current = app.healthcheck;
		if (
			!current ||
			current.url !== nextHealthcheck.url ||
			(nextHealthcheck.interval_ms !== undefined &&
				current.interval_ms !== nextHealthcheck.interval_ms) ||
			(nextHealthcheck.threshold !== undefined && current.threshold !== nextHealthcheck.threshold)
		) {
			body.healthcheck = nextHealthcheck;
		}
	} else if (app.healthcheck) {
		// The PATCH route uses an empty URL to clear the healthcheck. `null`
		// would mean “leave unchanged”, so it must not be used here.
		body.healthcheck = { url: '' };
	}

	if (draft.openIn !== app.open_in) {
		if (!isEditableAppOpenIn(draft.openIn)) {
			throw new Error('Open mode must be slim_window, tab, or window.');
		}
		body.open_in = draft.openIn;
	}
	if (draft.hidden !== app.hidden) body.hidden = draft.hidden;
	if (draft.tooltip !== app.tooltip) body.tooltip = draft.tooltip;

	const group = draft.group.trim();
	const currentGroup = app.group ?? '';
	if (group !== currentGroup) body.group = group || null;

	if (draft.enablement !== 'unchanged') {
		body.enabled = draft.enablement === 'enabled';
	}
	return body;
}

/** Show field-level API validation details without hiding the API message. */
export function appManagementErrorMessage(error: unknown, fallback: string): string {
	if (error instanceof ApiError) {
		const validations = error.validations
			?.map((validation) => `${validation.field}: ${validation.detail}`)
			.join('; ');
		return validations ? `${error.message} (${validations})` : error.message || fallback;
	}
	return error instanceof Error ? error.message || fallback : fallback;
}
