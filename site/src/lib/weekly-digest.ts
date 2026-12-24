/**
 * Weekly failed-workspace-build digest: row detection, the detail view's
 * content parser, and the preference-state derivation.
 *
 * The digest is a separate periodic report (`weekly-failed-build-digest`),
 * NOT one of the immediate workspace-event kinds: the server's digest worker
 * renders the bounded projection with the deterministic line grammar pinned
 * by `parseWeeklyDigest` below (mirror of `render_digest_content` in
 * `crates/libredev-server/src/notify/report.rs`). Grammar:
 *
 *   Template {name}: {n} failed build(s) this week.
 *   Window {iso} to {iso}; {v} version(s), {w} workspace(s) affected.
 *   Version {name}: {n} failed build(s)
 *   - {workspace} build #{n} ({transition}, reason {reason}) at {iso}
 *   - {k} more failure(s) for this version omitted; the digest lists the {10} most recent.
 *
 * Summary lines precede the first `Version ` heading; totals beyond the
 * bounded failure list stay exact and the omission line says so.
 */

import { isNotificationDisabled } from './notification-settings';
import type { NotificationPreference, NotificationTemplate } from './api/notifications';

/** Stable public kind; mirrors `WEEKLY_FAILED_BUILD_DIGEST_KIND` (0057 seed). */
export const WEEKLY_FAILED_BUILD_DIGEST_KIND = 'weekly-failed-build-digest';

/** Inbox rows of this kind render the digest detail view. */
export function isWeeklyDigestRow(templateName: string): boolean {
	return templateName === WEEKLY_FAILED_BUILD_DIGEST_KIND;
}

export interface DigestFailureEntry {
	kind: 'failure';
	workspace: string;
	buildNumber: number;
	transition: string;
	reason: string;
	failedAt: string;
}

export interface DigestOmissionEntry {
	kind: 'omission';
	/** Failures beyond the per-version bound (exact, from the server). */
	omitted: number;
}

export type DigestEntry = DigestFailureEntry | DigestOmissionEntry;

export interface DigestVersionSection {
	versionName: string;
	/** Exact window count for the version, never the bounded list length. */
	failedBuilds: number;
	entries: DigestEntry[];
}

export interface ParsedWeeklyDigest {
	/** Lines before the first version heading (summary + window facts). */
	summary: string[];
	versions: DigestVersionSection[];
}

const HEADING = /^Version (.+): (\d+) failed build\(s\)$/;
const FAILURE = /^- (.+) build #(\d+) \(([^,]+), reason ([^)]+)\) at (.+)$/;
const OMISSION = /^- (\d+) more failure\(s\) for this version omitted; the digest lists the \d+ most recent\.$/;

/**
 * Parse the digest body into accessible detail structure. Unrecognized
 * lines stay in the summary (or the nearest section's raw list is never
 * fabricated), so a server copy change degrades to plain text instead of
 * dropping content — the caller falls back to the raw body when `versions`
 * is empty and `summary` cannot explain the row either.
 */
export function parseWeeklyDigest(content: string): ParsedWeeklyDigest {
	const parsed: ParsedWeeklyDigest = { summary: [], versions: [] };
	for (const raw of content.split('\n')) {
		const line = raw.trimEnd();
		if (!line.trim()) continue;
		const heading = HEADING.exec(line);
		if (heading) {
			parsed.versions.push({
				versionName: heading[1],
				failedBuilds: Number(heading[2]),
				entries: [],
			});
			continue;
		}
		if (parsed.versions.length > 0) {
			const section = parsed.versions[parsed.versions.length - 1];
			const failure = FAILURE.exec(line);
			if (failure) {
				section.entries.push({
					kind: 'failure',
					workspace: failure[1],
					buildNumber: Number(failure[2]),
					transition: failure[3],
					reason: failure[4],
					failedAt: failure[5],
				});
				continue;
			}
			const omission = OMISSION.exec(line);
			if (omission) {
				section.entries.push({ kind: 'omission', omitted: Number(omission[1]) });
				continue;
			}
		}
		parsed.summary.push(line);
	}
	return parsed;
}

/** The digest template row, when the deployment has migration 0057. */
export function weeklyDigestTemplate(
	templates: readonly NotificationTemplate[]
): NotificationTemplate | undefined {
	return templates.find((template) => template.name === WEEKLY_FAILED_BUILD_DIGEST_KIND);
}

export type WeeklyDigestPreferenceState =
	| { status: 'unavailable' }
	| { status: 'enabled'; template: NotificationTemplate }
	| { status: 'disabled'; template: NotificationTemplate };

/**
 * Digest preference state on the existing generic preference machinery:
 * explicit preference row wins, the template default (enabled) fills the
 * gap; a deployment without the 0057 template row reports `unavailable`
 * instead of pretending the toggle exists.
 */
export function weeklyDigestPreferenceState(
	templates: readonly NotificationTemplate[],
	preferences: readonly NotificationPreference[]
): WeeklyDigestPreferenceState {
	const template = weeklyDigestTemplate(templates);
	if (!template) return { status: 'unavailable' };
	return isNotificationDisabled(preferences, template)
		? { status: 'disabled', template }
		: { status: 'enabled', template };
}

/** Sparse `template_disabled_map` patch for the digest toggle. */
export function weeklyDigestPreferencePatch(
	templateId: string,
	enabled: boolean
): Record<string, boolean> {
	return { [templateId]: !enabled };
}
