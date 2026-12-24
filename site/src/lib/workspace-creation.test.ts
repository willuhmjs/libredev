import { describe, expect, it } from 'vitest';
import {
	canPickTemplateVersion,
	ownerForSubmit,
	ownerPickerEntries,
	workspaceVersionForSubmit,
} from './workspace-creation';

describe('workspace creation template-version authorization', () => {
	it('offers the picker only after an explicit allow decision', () => {
		expect(canPickTemplateVersion(undefined)).toBe(false);
		expect(canPickTemplateVersion(false)).toBe(false);
		expect(canPickTemplateVersion(true)).toBe(true);
	});

	it('forces non-managers to the active version even for a forged selection', () => {
		expect(workspaceVersionForSubmit('older-version', 'active-version', false)).toBe(
			'active-version'
		);
		expect(workspaceVersionForSubmit('active-version', 'active-version', false)).toBe(
			'active-version'
		);
		expect(workspaceVersionForSubmit('older-version', null, false)).toBe('');
	});

	it('preserves an authorized template manager selection', () => {
		expect(workspaceVersionForSubmit('older-version', 'active-version', true)).toBe(
			'older-version'
		);
		expect(workspaceVersionForSubmit('', 'active-version', true)).toBe('');
	});
});

describe('ownerForSubmit', () => {
	it('routes the empty selection and self to the plain create endpoint', () => {
		expect(ownerForSubmit('', 'me')).toBeNull();
		expect(ownerForSubmit('   ', 'me')).toBeNull();
		expect(ownerForSubmit('me', 'me')).toBeNull();
		// Identity still loading: an empty selection stays self-service.
		expect(ownerForSubmit('', undefined)).toBeNull();
	});

	it('routes another username to the owner-scoped endpoint', () => {
		expect(ownerForSubmit('ada', 'me')).toBe('ada');
		expect(ownerForSubmit(' ada ', 'me')).toBe('ada');
		// A selection that merely equals nobody cannot become self-service.
		expect(ownerForSubmit('ada', undefined)).toBe('ada');
	});
});

describe('ownerPickerEntries', () => {
	it('drops the caller so the dedicated yourself entry stays singular', () => {
		const owners = [
			{ id: 'u1', username: 'me', name: 'Me', avatar_url: '' },
			{ id: 'u2', username: 'ada', name: 'Ada', avatar_url: '' },
		];
		expect(ownerPickerEntries(owners, 'me')).toEqual([
			{ id: 'u2', username: 'ada', name: 'Ada', avatar_url: '' },
		]);
	});

	it('keeps the full listing while the session user is unknown', () => {
		const owners = [
			{ id: 'u1', username: 'me', name: 'Me', avatar_url: '' },
			{ id: 'u2', username: 'ada', name: 'Ada', avatar_url: '' },
		];
		expect(ownerPickerEntries(owners, undefined)).toEqual(owners);
	});
});
