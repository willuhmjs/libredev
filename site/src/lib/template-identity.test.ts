import { describe, expect, it } from 'vitest';
import {
	resolveTemplateName,
	templateIdentitySearch,
	withTemplateIdentity,
} from './template-identity';

/** Minimal rows: the resolver only reads `name` (and identity callers `id`). */
function row(id: string, name: string) {
	return { id, name } as never;
}

describe('resolveTemplateName', () => {
	it('requires an exact (case-insensitive, trimmed) single match', () => {
		const items = [row('tpl-1', 'coder'), row('tpl-2', 'other')];
		expect(resolveTemplateName(items, 'coder')).toEqual({
			status: 'found',
			template: items[0],
		});
		expect(resolveTemplateName(items, 'Coder')).toEqual({ status: 'found', template: items[0] });
		expect(resolveTemplateName(items, ' coder ')).toEqual({ status: 'found', template: items[0] });
	});

	it('never matches a prefix or a different name', () => {
		const items = [row('tpl-1', 'coder'), row('tpl-2', 'coder-pro')];
		expect(resolveTemplateName(items, 'coder-pro')).toEqual({
			status: 'found',
			template: items[1],
		});
		expect(resolveTemplateName(items, 'cod')).toEqual({ status: 'not-found' });
		expect(resolveTemplateName(items, '')).toEqual({ status: 'not-found' });
	});

	it('reports a missing name as not-found rather than picking a different row', () => {
		// The other organization's same-named template is out of scope of
		// `items` by construction: callers pass the ORG-SCOPED listing.
		expect(resolveTemplateName([row('tpl-1', 'other')], 'coder')).toEqual({
			status: 'not-found',
		});
	});

	it('fails closed on duplicates instead of choosing the first match', () => {
		const items = [row('tpl-1', 'coder'), row('tpl-2', 'CODER')];
		const resolution = resolveTemplateName(items, 'coder');
		expect(resolution.status).toBe('ambiguous');
		if (resolution.status === 'ambiguous') {
			expect(resolution.matches.map((match) => match.id)).toEqual(['tpl-1', 'tpl-2']);
		}
	});
});

describe('templateIdentitySearch / withTemplateIdentity', () => {
	it('carries the organization as the shared deep-link query parameter', () => {
		expect(templateIdentitySearch('org-1')).toBe('?organization=org-1');
		expect(templateIdentitySearch('')).toBe('');
	});

	it('pins the exact template id when the source navigation knows it', () => {
		expect(templateIdentitySearch('org-1', 'tpl-9')).toBe('?organization=org-1&template=tpl-9');
		expect(templateIdentitySearch('', 'tpl-9')).toBe('?template=tpl-9');
	});

	it('appends identity to resolved hrefs without breaking existing queries', () => {
		expect(withTemplateIdentity('/templates/coder', 'org-1')).toBe(
			'/templates/coder?organization=org-1'
		);
		expect(withTemplateIdentity('/templates/coder?tab=docs', 'org-1', 'tpl-9')).toBe(
			'/templates/coder?tab=docs&organization=org-1&template=tpl-9'
		);
		// Nothing known about identity: the href passes through untouched.
		expect(withTemplateIdentity('/templates/coder', '')).toBe('/templates/coder');
	});

	it('encodes identifiers that need it', () => {
		expect(templateIdentitySearch('org & co')).toBe('?organization=org+%26+co');
	});
});
