import { describe, expect, it } from 'vitest';
import { ApiError } from './api/client';
import {
	buildAutomaticUpdatesUpdate,
	buildWorkspaceRenameUpdate,
	canUpdateAutomaticUpdates,
	canUpdateWorkspace,
	validateWorkspaceName,
	workspaceSettingsErrorMessage,
} from './workspace-settings';

describe('workspace rename settings', () => {
	it('builds a one-key rename request body', () => {
		expect(buildWorkspaceRenameUpdate('dev-2', 'dev')).toEqual({ name: 'dev-2' });
		expect(buildWorkspaceRenameUpdate('dev', 'dev')).toBeNull();
	});

	it('accepts the server name rule and rejects malformed names', () => {
		expect(validateWorkspaceName('a')).toBeNull();
		expect(validateWorkspaceName('a'.repeat(64))).toBeNull();
		expect(() => buildWorkspaceRenameUpdate('Dev', 'dev')).toThrow(/lowercase letter/i);
		expect(() => buildWorkspaceRenameUpdate('1dev', 'dev')).toThrow(/1-64 characters/i);
		expect(() => buildWorkspaceRenameUpdate('dev_1', 'dev')).toThrow(/lowercase letters/i);
		expect(() => buildWorkspaceRenameUpdate('a'.repeat(65), 'dev')).toThrow(/1-64 characters/i);
	});

	it('treats only an explicit can_update denial as read-only', () => {
		expect(canUpdateWorkspace(true)).toBe(true);
		expect(canUpdateWorkspace(undefined)).toBe(true);
		expect(canUpdateWorkspace(false)).toBe(false);
	});
});

describe('automatic-update policy settings', () => {
	it.each(['never', 'always'] as const)('submits the existing field for %s', (choice) => {
		const current = choice === 'never' ? 'always' : 'never';
		expect(
			buildAutomaticUpdatesUpdate(current, choice, { canUpdate: true, lockUpdates: false })
		).toEqual({ automatic_updates: choice });
		expect(
			buildAutomaticUpdatesUpdate(choice, choice, { canUpdate: true, lockUpdates: false })
		).toEqual({});
	});

	it('rejects the generated unknown fallback instead of submitting it', () => {
		expect(() =>
			buildAutomaticUpdatesUpdate('never', 'unknown', {
				canUpdate: true,
				lockUpdates: false,
			})
		).toThrow(/either 'always' or 'never'/);
	});

	it('makes locked and read-only policies unavailable and refuses changed requests', () => {
		expect(canUpdateAutomaticUpdates({ canUpdate: true, lockUpdates: false })).toBe(true);
		expect(canUpdateAutomaticUpdates({ canUpdate: true, lockUpdates: true })).toBe(false);
		expect(canUpdateAutomaticUpdates({ canUpdate: false, lockUpdates: false })).toBe(false);
		expect(() =>
			buildAutomaticUpdatesUpdate('never', 'always', { canUpdate: true, lockUpdates: true })
		).toThrow(/locked/);
		expect(() =>
			buildAutomaticUpdatesUpdate('never', 'always', { canUpdate: false, lockUpdates: false })
		).toThrow(/permission/);
	});
});

describe('workspace settings API errors', () => {
	it('prefers field validation details and otherwise uses the API message', () => {
		const error = new ApiError(400, {
			message: 'Invalid workspace settings.',
			validations: [
				{ field: 'name', detail: 'name is already in use' },
				{ field: 'automatic_updates', detail: 'updates are locked' },
			],
		});
		expect(workspaceSettingsErrorMessage(error, 'Fallback')).toBe(
			'name: name is already in use; automatic_updates: updates are locked'
		);
		expect(
			workspaceSettingsErrorMessage(
				new ApiError(403, { message: 'Update grant required' }),
				'Fallback'
			)
		).toBe('Update grant required');
		expect(workspaceSettingsErrorMessage(null, 'Fallback')).toBe('Fallback');
	});
});
