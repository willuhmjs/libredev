import { describe, expect, it } from 'vitest';
import {
	assignmentChanges,
	canEditCustomRole,
	grantsFromSelection,
	roleDisplayNameError,
	roleLabel,
	roleNameError,
	selectionFromGrants,
} from './organization-roles';

describe('organization role editor values', () => {
	it('round-trips concrete grants and preserves deny precedence', () => {
		const selection = selectionFromGrants([
			{ level: 'org', effect: 'allow', resource_type: 'template', action: 'read' },
			{ level: 'org', effect: 'deny', resource_type: 'workspace', action: 'create' },
			{ level: 'org', effect: 'allow', resource_type: 'template', action: 'read' },
		]);
		expect(grantsFromSelection(selection)).toEqual([
			{ effect: 'allow', resource_type: 'template', action: 'read' },
			{ effect: 'deny', resource_type: 'workspace', action: 'create' },
		]);
	});

	it('keeps wildcard grants editable instead of dropping them', () => {
		const selection = selectionFromGrants([
			{ level: 'org', effect: 'allow', resource_type: '*', action: 'read' },
		]);
		expect(grantsFromSelection(selection)).toEqual([
			{ effect: 'allow', resource_type: '*', action: 'read' },
		]);
	});

	it('validates the server name and display-name grammar', () => {
		expect(roleNameError('Template-Reader')).toBeNull();
		expect(roleNameError('bad_name')).toMatch(/letters, digits/);
		expect(roleNameError('bad--name')).toMatch(/single hyphens/);
		expect(roleNameError('new')).toMatch(/reserved/);
		expect(roleNameError('a'.repeat(33))).toMatch(/32/);
		expect(roleDisplayNameError('a'.repeat(101))).toMatch(/100/);
		expect(roleDisplayNameError('ok')).toBeNull();
	});

	it('labels roles and keeps system roles read-only', () => {
		expect(roleLabel({ display_name: '', name: 'reader' })).toBe('reader');
		expect(roleLabel({ display_name: 'Reader', name: 'reader' })).toBe('Reader');
		expect(canEditCustomRole({ is_system: false, built_in: false })).toBe(true);
		expect(canEditCustomRole({ is_system: true, built_in: true })).toBe(false);
	});
});

describe('organization role assignment deltas', () => {
	it('identifies additions and removals without touching other roles', () => {
		expect(assignmentChanges(['one', 'two'], ['two', 'three'])).toEqual({
			added: ['three'],
			removed: ['one'],
		});
		expect(assignmentChanges(['one'], ['one'])).toEqual({ added: [], removed: [] });
	});
});
