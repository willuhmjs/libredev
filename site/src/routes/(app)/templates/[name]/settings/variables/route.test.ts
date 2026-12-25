import { resolve } from '$app/paths';
import { render } from 'svelte/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type {
	TemplateClassicVariable,
	TemplateRecord,
	TemplateVersionRecord,
} from '$lib/api/templates';
import { withTemplateIdentity } from '$lib/template-identity';

const mocks = vi.hoisted(() => ({
	templateData: undefined as unknown,
	versionsData: [] as unknown[],
	variablesData: [] as unknown[],
	invalidateQueries: vi.fn(),
}));

vi.mock('@tanstack/svelte-query', () => ({
	queryOptions: (options: unknown) => options,
	useQueryClient: () => ({ invalidateQueries: mocks.invalidateQueries }),
}));

vi.mock('$app/stores', () => ({
	page: {
		subscribe: (run: (value: { data: { me: null } }) => void) => {
			run({ data: { me: null } });
			return () => {};
		},
	},
}));

vi.mock('$lib/template-identity.svelte', async () => {
	const { withTemplateIdentity: appendIdentity } = await import('$lib/template-identity');
	return {
		useTemplateIdentity: () => ({
			name: 'coder',
			resolving: false,
			missing: false,
			byName: () => ({
				queryKey: ['templates', 'by-name', 'org-a', 'tpl-a', 'coder'],
				enabled: true,
			}),
			// Keep the real identity helper in the render path. A page that
			// drops this wrapper therefore loses the query parameters in the
			// rendered href and fails these tests.
			withIdentity: (href: string) => appendIdentity(href, 'org-a', 'tpl-a'),
		}),
	};
});

vi.mock('$lib/query.svelte', () => ({
	reactiveQuery: (factory: () => { queryKey: readonly unknown[] }) => {
		const key = factory().queryKey.map(String);
		if (key.includes('by-name')) {
			return { data: mocks.templateData, error: null, isPending: false, isError: false };
		}
		if (key.includes('versions')) {
			return { data: mocks.versionsData, error: null, isPending: false, isError: false };
		}
		if (key.includes('variables')) {
			return { data: mocks.variablesData, error: null, isPending: false, isError: false };
		}
		throw new Error(`Unexpected template variables query: ${key.join('/')}`);
	},
}));

import VariablesPage from './+page.svelte';

const template = {
	id: 'tpl-a',
	organization_id: 'org-a',
	name: 'coder',
	display_name: 'Coder',
	description: '',
	icon: '',
	provisioner: 'terraform',
	active_version_id: 'ver-active',
	created_by: 'user-a',
	deprecated_reason: '',
	allow_renames: true,
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-01T00:00:00Z',
} satisfies TemplateRecord;

const activeVersion = {
	id: 'ver-active',
	template_id: 'tpl-a',
	organization_id: 'org-a',
	name: 'active-v1',
	message: '',
	readme: '',
	source_file_id: 'file-active',
	import_job_id: 'job-active',
	archived: false,
	job_status: 'succeeded',
	workspace_count: 0,
	created_at: '2026-01-01T00:00:00Z',
	updated_at: '2026-01-01T00:00:00Z',
} satisfies TemplateVersionRecord;

const classicVariable = {
	name: 'image',
	description: 'Image to use',
	type: 'string',
	value: 'debian',
	default_value: 'debian',
	required: true,
	sensitive: false,
	has_value: true,
} satisfies TemplateClassicVariable;

function renderPage(): string {
	return render(VariablesPage).body;
}

/** Read an href from rendered HTML, not from the Svelte source text. */
function renderedHref(body: string, linkText: string): string {
	const link = body
		.match(/<a\b[^>]*>[\s\S]*?<\/a>/g)
		?.find((candidate) => candidate.includes(linkText));
	if (!link) throw new Error(`Missing rendered link containing: ${linkText}`);
	const href = link.match(/\bhref="([^"]*)"/)?.[1];
	if (!href) throw new Error(`Rendered link has no href: ${linkText}`);
	return href.replaceAll('&amp;', '&');
}

function expectIdentityTarget(href: string, pathname: string): void {
	const target = new URL(href, 'https://libredev.test');
	expect(target.pathname).toBe(pathname);
	expect(target.searchParams.get('organization')).toBe('org-a');
	expect(target.searchParams.get('template')).toBe('tpl-a');
	expect([...target.searchParams.keys()].sort()).toEqual(['organization', 'template']);
}

beforeEach(() => {
	mocks.templateData = template;
	mocks.versionsData = [activeVersion];
	mocks.variablesData = [];
	mocks.invalidateQueries = vi.fn();
});

describe('template variables identity links (executable render/helper coverage)', () => {
	it('renders the empty-list Edit template source href with organization and exact template ID', () => {
		mocks.variablesData = [];

		const href = renderedHref(renderPage(), 'Edit template source');

		expect(href).toBe(
			'/templates/coder/versions/active-v1/edit?organization=org-a&template=tpl-a'
		);
		expectIdentityTarget(href, '/templates/coder/versions/active-v1/edit');
	});

	it('renders Edit source instead with the same resolved identity target', () => {
		mocks.variablesData = [classicVariable];

		const body = renderPage();
		const href = renderedHref(body, 'Edit source instead');

		expect(body).toContain('Save and publish new version');
		expect(href).toBe(
			'/templates/coder/versions/active-v1/edit?organization=org-a&template=tpl-a'
		);
		expectIdentityTarget(href, '/templates/coder/versions/active-v1/edit');
	});

	// The private published state needs a browser interaction to reach this
	// branch. Until then, execute the real target helpers without claiming a
	// post-publish page render or navigation.
	it('resolves the post-publish View version target through the real route and identity helpers', () => {
		const published = { id: 'ver-published', name: 'published-v2' };
		const href = withTemplateIdentity(
			resolve('/(app)/templates/[name]/versions/[num]', {
				name: template.name,
				num: published.name,
			}),
			template.organization_id,
			template.id
		);

		expect(href).toBe(
			'/templates/coder/versions/published-v2?organization=org-a&template=tpl-a'
		);
		expectIdentityTarget(href, '/templates/coder/versions/published-v2');
	});
});
