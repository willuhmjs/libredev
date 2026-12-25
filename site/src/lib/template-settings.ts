/**
 * Pure logic behind the template settings form (`templates/[name]/settings`).
 *
 * The lifecycle PATCH is a merge document: only changed keys are sent, so a
 * half-filled form can never clobber fields it never showed. Names follow
 * the server rule in `templates/lifecycle.rs` (2-64 characters, lowercase
 * alphanumerics, `-`, `_`, starting alphanumeric, not ending on a
 * separator); an unchanged name is not a rename and skips validation of
 * the gate.
 */

import type { TemplateRecord, UpdateTemplateInput } from './api/templates';
import type { AppSharingLevel } from './api/types.gen';

export type PortShareLevel = Exclude<AppSharingLevel, 'unknown'>;

export const PORT_SHARE_LEVELS: readonly PortShareLevel[] = [
	'owner',
	'organization',
	'authenticated',
	'public',
];

const NAME_PATTERN = /^[a-z0-9][a-z0-9_-]{0,62}[a-z0-9]$/;

/** Editable slice of a template row, as the form holds it. */
export interface TemplateSettingsForm {
	name: string;
	display_name: string;
	description: string;
	icon: string;
	deprecation_message: string;
	allow_renames: boolean;
	max_port_share_level: PortShareLevel;
	browser_only: boolean;
}

/** Seed the form from a template row. */
export function templateSettingsForm(template: TemplateRecord): TemplateSettingsForm {
	return {
		name: template.name,
		display_name: template.display_name ?? '',
		description: template.description ?? '',
		icon: template.icon ?? '',
		deprecation_message: template.deprecated_reason ?? '',
		allow_renames: Boolean(template.allow_renames),
		max_port_share_level: isPortShareLevel(template.max_port_share_level)
			? template.max_port_share_level
			: 'owner',
		// Absence means the deployment predates the column, and the
		// pre-column behavior allowed every connection path.
		browser_only: Boolean(template.browser_only),
	};
}

/** Server-side name rule; returns a human message or null when valid. */
export function validateTemplateName(name: string): string | null {
	if (!NAME_PATTERN.test(name)) {
		return 'Name must be 2-64 characters: lowercase letters, digits, "-" or "_" (letters or digits on both ends).';
	}
	return null;
}

/**
 * Diff the form against the row into a PATCH body. Returns `null` when
 * nothing changed (the caller must not send an empty mutation) and a
 * one-key map when only `allow_renames` toggles — enabling the gate in the
 * same PATCH that renames is allowed by the server.
 */
export function buildTemplateUpdate(
	form: TemplateSettingsForm,
	template: TemplateRecord
): UpdateTemplateInput | null {
	const patch: UpdateTemplateInput = {};
	const name = form.name.trim();
	if (name !== template.name) {
		const invalid = validateTemplateName(name);
		if (invalid) throw new Error(invalid);
		patch.name = name;
	}
	if (form.display_name !== (template.display_name ?? '')) {
		patch.display_name = form.display_name;
	}
	if (form.description !== (template.description ?? '')) {
		patch.description = form.description;
	}
	if (form.icon !== (template.icon ?? '')) {
		patch.icon = form.icon;
	}
	if (form.deprecation_message !== (template.deprecated_reason ?? '')) {
		patch.deprecation_message = form.deprecation_message;
	}
	if (form.allow_renames !== Boolean(template.allow_renames)) {
		patch.allow_renames = form.allow_renames;
	}
	if (form.browser_only !== Boolean(template.browser_only)) {
		patch.browser_only = form.browser_only;
	}
	if (!isPortShareLevel(form.max_port_share_level)) {
		throw new Error(
			'Maximum port sharing level must be owner, organization, authenticated, or public.'
		);
	}
	const currentCap = isPortShareLevel(template.max_port_share_level)
		? template.max_port_share_level
		: 'owner';
	if (form.max_port_share_level !== currentCap) {
		patch.max_port_share_level = form.max_port_share_level;
	}
	return Object.keys(patch).length > 0 ? patch : null;
}

/** Runtime guard for values received from a select or an older API row. */
export function isPortShareLevel(value: unknown): value is PortShareLevel {
	return typeof value === 'string' && PORT_SHARE_LEVELS.includes(value as PortShareLevel);
}

/** Whether a requested delegation is no broader than the template cap. */
export function portShareLevelAllowed(level: unknown, max: unknown): boolean {
	if (!isPortShareLevel(level) || !isPortShareLevel(max)) return false;
	const rank = (value: PortShareLevel): number => PORT_SHARE_LEVELS.indexOf(value);
	return rank(level) <= rank(max);
}

/** Explain the practical effect of a cap, including existing-share cleanup. */
export function portShareCapExplanation(level: unknown): string {
	switch (level) {
		case 'owner':
			return 'Port sharing is disabled for workspace users. Existing shared ports are removed; the workspace owner and users granted workspace connect can still open ports.';
		case 'organization':
			return 'Allow the workspace owner and organization members. Authenticated and public shares are reduced to organization when this cap is saved.';
		case 'authenticated':
			return 'Allow any signed-in user. Public shares are reduced to authenticated when this cap is saved; workspace connect is still required.';
		case 'public':
			return 'Allow anyone with the port URL. Workspace connect is still required before a mesh dial.';
		default:
			return 'Choose the broadest audience workspace users may delegate. Existing broader shares are reduced or removed when the cap changes.';
	}
}

/**
 * Gate for the template delete dialog, mirroring the workspace delete
 * confirmation: the dialog demands the exact template name, literally —
 * no trimming, no case folding.
 */
export function templateDeleteConfirmationMatches(
	input: string,
	templateName: string | null | undefined
): boolean {
	if (typeof templateName !== 'string' || templateName.length === 0) return false;
	return input === templateName;
}

/** True when a delete attempt failed with the live-workspace 409 conflict. */
export function isTemplateWorkspaceConflict(error: unknown): boolean {
	return (
		typeof error === 'object' && error !== null && (error as { status?: unknown }).status === 409
	);
}

/**
 * Whether archiving a version needs the typed-name confirmation dialog.
 * Unarchive is reversible and never asks; the active version is refused
 * server-side, so the UI disables that button outright.
 */
export function archiveNeedsConfirmation(
	version: { id?: string; archived: boolean } | undefined,
	template: TemplateRecord | undefined
): boolean {
	if (!version) return false;
	if (version.archived) return false;
	return template?.active_version_id !== version.id;
}
