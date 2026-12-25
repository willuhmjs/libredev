/**
 * Pure logic behind the template lifecycle-policy editor
 * (`templates/[name]/settings`).
 *
 * The five managed facts — failed-build cleanup grace, dormancy window,
 * dormant auto-delete delay, activity-bump window, and the running-job
 * cancellation flag — live on the TEMPLATE row and are read live by the
 * scheduler sweeps and usage pings. A saved change therefore applies to
 * EXISTING workspaces on the next evaluation; nothing is copied per
 * workspace. (Dormancy itself is one-way: an already-dormant workspace does
 * not wake up when the window is later widened or disabled, and pausing
 * auto-deletion only stops workspaces whose deletion timestamp has not
 * passed yet.)
 *
 * Wire semantics mirrored here: the PATCH is a merge document — only changed
 * keys are sent; `0` is the explicit DISABLED value (never "unset"); an
 * empty input box means "leave the stored value alone" (these columns are
 * NOT NULL — the server has no "clear to null"); negatives are refused
 * client-side with the same rule the server enforces. Template lifecycle
 * durations are capped at 100 years so deadline arithmetic cannot overflow and
 * silently disable autostop.
 */

import type { TemplateRecord, UpdateTemplateInput } from './api/templates';
import type { TemplateScheduleView } from './api/workspaces';
import { formatDurationMs } from './status';

/** Shared server ceiling for template lifecycle durations (100 365-day years). */
export const MAX_POLICY_MS = 3_153_600_000_000;

/** Millisecond policy fields, in display order. */
export const POLICY_MS_FIELDS = [
	'failure_ttl_ms',
	'dormant_after_ms',
	'auto_delete_when_dormant_ms',
	'activity_bump_ms',
] as const;

export type PolicyMsField = (typeof POLICY_MS_FIELDS)[number];

/** One policy key with its help text and zero-disabled wording. */
export const POLICY_FIELD_META: Record<
	PolicyMsField,
	{ label: string; help: string; disabledLabel: string }
> = {
	failure_ttl_ms: {
		label: 'Clean up failed builds after',
		help: 'Grace period before the scheduler cleans up a workspace whose last build failed. 0 disables automatic cleanup of failed builds.',
		disabledLabel: 'Disabled — failed builds are never cleaned up automatically',
	},
	dormant_after_ms: {
		label: 'Auto-dormant after inactivity',
		help: 'Inactivity window after which the scheduler turns a stopped workspace dormant. 0 disables automatic dormancy.',
		disabledLabel: 'Disabled — workspaces never go dormant automatically',
	},
	auto_delete_when_dormant_ms: {
		label: 'Delete dormant workspaces after',
		help: 'Delay after dormancy before the scheduler auto-deletes the workspace. 0 stops auto-deletion — including workspaces that are already dormant (unless their deletion time has already passed).',
		disabledLabel: 'Disabled — dormant workspaces are never auto-deleted',
	},
	activity_bump_ms: {
		label: 'Activity extends autostop by',
		help: 'The ordinary target is now + this window. If it strictly crosses a future autostart allowed by the template, workspace lock, and active owner, the target becomes autostart + effective TTL. Existing deadlines move forward only and stay capped at the build maximum. 0 disables the activity bump.',
		disabledLabel: 'Disabled — activity never extends the autostop deadline',
	},
};

/** Editor state: text inputs keep raw strings; the checkbox is a boolean. */
export interface TemplatePoliciesForm {
	failure_ttl_ms: string;
	dormant_after_ms: string;
	auto_delete_when_dormant_ms: string;
	activity_bump_ms: string;
	allow_user_cancel_jobs: boolean;
}

/** Seed the editor from a template row; absent keys start blank ("keep"). */
export function templatePoliciesForm(template: TemplateRecord): TemplatePoliciesForm {
	return {
		failure_ttl_ms: msInput(template.failure_ttl_ms),
		dormant_after_ms: msInput(template.dormant_after_ms),
		auto_delete_when_dormant_ms: msInput(template.auto_delete_when_dormant_ms),
		activity_bump_ms: msInput(template.activity_bump_ms),
		allow_user_cancel_jobs: template.allow_user_cancel_jobs !== false,
	};
}

function msInput(value: number | null | undefined): string {
	return typeof value === 'number' && Number.isFinite(value) && value >= 0
		? String(value)
		: '';
}

/**
 * Validate one millisecond input. Empty means "leave unchanged" and is
 * always valid; anything else must be a whole number of milliseconds between
 * zero (disabled) and the shared 100-year ceiling. Returns a human message or null.
 */
export function validatePolicyMs(raw: string): string | null {
	const trimmed = raw.trim();
	if (trimmed === '') return null;
	if (!/^\d+$/.test(trimmed)) {
		return 'Must be a whole number of milliseconds, or empty to leave unchanged.';
	}
	const value = Number(trimmed);
	if (!Number.isSafeInteger(value) || value > MAX_POLICY_MS) {
		return `Must stay within the range the server accepts (at most ${MAX_POLICY_MS} ms, or 100 years).`;
	}
	return null;
}

/**
 * Diff the policy editor against the row into a sparse PATCH body. Returns
 * `null` when nothing changed (the caller must not send an empty mutation)
 * and throws with the first validation message when an input is malformed.
 * Only changed keys are serialized; a stored `0` re-entered as `0` is not a
 * change, while typing `0` over a non-zero value is the explicit disable.
 */
export function buildTemplatePoliciesUpdate(
	form: TemplatePoliciesForm,
	template: TemplateRecord
): UpdateTemplateInput | null {
	const patch: UpdateTemplateInput = {};
	for (const field of POLICY_MS_FIELDS) {
		const raw = form[field].trim();
		if (raw === '') continue; // empty = leave the stored value alone
		const invalid = validatePolicyMs(raw);
		if (invalid) throw new Error(`${POLICY_FIELD_META[field].label}: ${invalid}`);
		const value = Number(raw);
		const current = template[field];
		if (current === undefined) {
			// Pre-column deployment row: any explicit value is a change.
			patch[field] = value;
		} else if (value !== current) {
			patch[field] = value;
		}
	}
	const currentCancel = template.allow_user_cancel_jobs !== false;
	if (form.allow_user_cancel_jobs !== currentCancel) {
		patch.allow_user_cancel_jobs = form.allow_user_cancel_jobs;
	}
	return Object.keys(patch).length > 0 ? patch : null;
}

/** One line of the read-only status panel projected from either wire shape. */
export interface PolicyStatusRow {
	field: PolicyMsField;
	label: string;
	/** Human duration, `Disabled`, or `Unknown` for pre-column rows. */
	value: string;
	disabled: boolean;
	unknown: boolean;
}

/** Project the schedule view (every key always present) into status rows. */
export function policyStatusFromSchedule(view: TemplateScheduleView): PolicyStatusRow[] {
	return POLICY_MS_FIELDS.map((field) =>
		policyStatusRow(field, view[field] as number | undefined)
	);
}

/** Project a template row (keys may be absent on old deployments). */
export function policyStatusFromRow(template: TemplateRecord): PolicyStatusRow[] {
	return POLICY_MS_FIELDS.map((field) =>
		policyStatusRow(field, template[field] as number | undefined)
	);
}

function policyStatusRow(field: PolicyMsField, value: number | undefined): PolicyStatusRow {
	const meta = POLICY_FIELD_META[field];
	if (value === undefined || !Number.isFinite(value) || value < 0) {
		return { field, label: meta.label, value: 'Unknown', disabled: false, unknown: true };
	}
	if (value === 0) {
		return { field, label: meta.label, value: meta.disabledLabel, disabled: true, unknown: false };
	}
	return {
		field,
		label: meta.label,
		value: formatDurationMs(value) ?? `${value} ms`,
		disabled: false,
		unknown: false,
	};
}

/** Human line for the cancellation flag, tolerant of pre-column rows. */
export function cancelJobsLabel(allow: boolean | undefined): string {
	if (allow === undefined) return 'Unknown — older deployments allow running-job cancellation';
	return allow
		? 'Workspace users may cancel running jobs'
		: 'Running-job cancellation is restricted: ONLY the deployment owner role overrides after the normal authorization ceiling; workspace ownership alone does not; pending jobs remain exempt';
}

/**
 * Message shown after a successful policy save: the values are live for
 * EXISTING workspaces at the next scheduler sweep / usage ping, with the
 * two one-way caveats spelled out honestly.
 */
export function policiesSavedNotice(): string {
	return 'Saved. The scheduler and activity pings read these values live, so they apply to existing workspaces at the next evaluation. Already-dormant workspaces stay dormant, and pausing auto-deletion only helps workspaces whose deletion time has not passed.';
}
