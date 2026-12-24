import { ApiError } from './api/client';
import {
	WORKSPACE_NAME_PATTERN,
	type UpdateWorkspaceRequest,
	type UpdateWorkspaceSchedulingRequest,
} from './api/workspaces';
import type { AutomaticUpdates } from './api/types.gen';

export type EditableAutomaticUpdates = Exclude<AutomaticUpdates, 'unknown'>;

/** The list/mutation views can omit `can_update`; only an explicit denial is read-only. */
export function canUpdateWorkspace(canUpdate: boolean | undefined): boolean {
	return canUpdate !== false;
}

/** Server-side workspace name rule, with a form-friendly explanation. */
export function validateWorkspaceName(name: string): string | null {
	if (!WORKSPACE_NAME_PATTERN.test(name)) {
		return 'Name must be 1-64 characters: start with a lowercase letter, then use lowercase letters, digits, or “-”.';
	}
	return null;
}

/** Build a one-key rename merge document, or return null for an unchanged name. */
export function buildWorkspaceRenameUpdate(
	name: string,
	currentName: string
): UpdateWorkspaceRequest | null {
	if (name === currentName) return null;
	const invalid = validateWorkspaceName(name);
	if (invalid) throw new Error(invalid);
	return { name };
}

export function isEditableAutomaticUpdates(
	value: AutomaticUpdates
): value is EditableAutomaticUpdates {
	return value === 'always' || value === 'never';
}

/** Update-policy changes require both the Update grant and an unlocked workspace. */
export function canUpdateAutomaticUpdates(policy: {
	canUpdate: boolean;
	lockUpdates: boolean;
}): boolean {
	return policy.canUpdate && !policy.lockUpdates;
}

/** Diff the existing `automatic_updates` field without introducing another policy representation. */
export function buildAutomaticUpdatesUpdate(
	current: AutomaticUpdates,
	selected: AutomaticUpdates,
	policy: { canUpdate: boolean; lockUpdates: boolean }
): UpdateWorkspaceSchedulingRequest {
	if (selected === current) return {};
	if (!policy.canUpdate) {
		throw new Error('You do not have permission to update this workspace.');
	}
	if (policy.lockUpdates) {
		throw new Error('Automatic updates are locked for this workspace.');
	}
	if (!isEditableAutomaticUpdates(selected)) {
		throw new Error("Automatic updates must be either 'always' or 'never'.");
	}
	return { automatic_updates: selected };
}

/** Render server validation details first, then the API message, then a local fallback. */
export function workspaceSettingsErrorMessage(error: unknown, fallback: string): string {
	if (error instanceof ApiError) {
		const validations = error.validations
			?.map((validation) => `${validation.field}: ${validation.detail}`)
			.join('; ');
		return validations || error.message;
	}
	return error instanceof Error ? error.message : fallback;
}
