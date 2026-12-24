import { describe, expect, it } from 'vitest';
import {
	bulkDeleteConfirmationMatches,
	deleteConfirmationMatches,
	deleteCountConfirmationMatches,
} from './workspace-delete';

describe('deleteConfirmationMatches', () => {
	it('confirms only the exact workspace name', () => {
		expect(deleteConfirmationMatches('my-app', 'my-app')).toBe(true);
	});

	it('refuses wrong, partial, and near-miss names', () => {
		expect(deleteConfirmationMatches('my-ap', 'my-app')).toBe(false);
		expect(deleteConfirmationMatches('my-app-2', 'my-app')).toBe(false);
		expect(deleteConfirmationMatches('', 'my-app')).toBe(false);
		// No trimming: a stray space is a mistype, not a confirmation.
		expect(deleteConfirmationMatches(' my-app', 'my-app')).toBe(false);
		expect(deleteConfirmationMatches('my-app ', 'my-app')).toBe(false);
		// No case folding either; exact means exact.
		expect(deleteConfirmationMatches('My-App', 'my-app')).toBe(false);
	});

	it('can never be confirmed against a missing name', () => {
		expect(deleteConfirmationMatches('', '')).toBe(false);
		expect(deleteConfirmationMatches('anything', '')).toBe(false);
		expect(deleteConfirmationMatches('', null)).toBe(false);
		expect(deleteConfirmationMatches('x', undefined)).toBe(false);
	});
});

describe('bulk delete confirmation', () => {
	it('requires the exact name for one workspace', () => {
		const one = [{ name: 'my-app' }];
		expect(bulkDeleteConfirmationMatches('my-app', one)).toBe(true);
		expect(bulkDeleteConfirmationMatches('my-ap', one)).toBe(false);
		expect(bulkDeleteConfirmationMatches(' my-app', one)).toBe(false);
	});

	it('requires the exact count for multiple workspaces', () => {
		const many = [{ name: 'one' }, { name: 'two' }];
		expect(bulkDeleteConfirmationMatches('2', many)).toBe(true);
		expect(bulkDeleteConfirmationMatches('one', many)).toBe(false);
		expect(bulkDeleteConfirmationMatches('02', many)).toBe(false);
		expect(bulkDeleteConfirmationMatches(' 2', many)).toBe(false);
		expect(bulkDeleteConfirmationMatches('2 ', many)).toBe(false);
	});

	it('never confirms an empty selection', () => {
		expect(bulkDeleteConfirmationMatches('', [])).toBe(false);
		expect(bulkDeleteConfirmationMatches('0', [])).toBe(false);
		expect(deleteCountConfirmationMatches('1', 0)).toBe(false);
		expect(deleteCountConfirmationMatches('1.5', 1.5)).toBe(false);
	});
});
