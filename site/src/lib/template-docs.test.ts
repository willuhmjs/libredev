import { describe, expect, it } from 'vitest';
import { findActiveTemplateVersion } from './template-docs';

const versions = [
	{ id: 'version-old', name: 'v1', readme: '# Old' },
	{ id: 'version-active', name: 'v2', readme: '# Active' },
	{ id: 'version-new', name: 'v3', readme: '# Newest' },
];

describe('findActiveTemplateVersion', () => {
	it('selects the active id rather than the first or newest version', () => {
		expect(findActiveTemplateVersion('version-active', versions)).toBe(versions[1]);
	});

	it('returns no version when the template has no active version', () => {
		expect(findActiveTemplateVersion(null, versions)).toBeUndefined();
		expect(findActiveTemplateVersion(undefined, versions)).toBeUndefined();
	});

	it('returns no version when the active id is not available', () => {
		expect(findActiveTemplateVersion('version-missing', versions)).toBeUndefined();
		expect(findActiveTemplateVersion('version-active', undefined)).toBeUndefined();
	});
});
