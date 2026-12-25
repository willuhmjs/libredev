import { render } from 'svelte/server';
import { describe, expect, it } from 'vitest';
import type { TemplateRecord } from '$lib/api/templates';
import type { ParameterDiagnostic } from '$lib/api/parameters';
import EmbedView from './embed-view.svelte';

const template = {
	id: 'tpl-a',
	organization_id: 'org-a',
	name: 'team',
	active_version_id: 'ver-a',
} as unknown as TemplateRecord;

function props(
	extra: {
		evaluating?: boolean;
		evaluationError?: string;
		errors?: Record<string, string>;
		warnings?: ParameterDiagnostic[];
	} = {}
) {
	return {
		template,
		origin: 'https://libredev.example',
		workspacePath: '/templates/team/new-workspace',
		descriptors: [],
		parametersLoaded: true,
		...extra,
	};
}

describe('Template embed view', () => {
	it('renders both modes, a manual-only test action, and an accessible LibreDev button', () => {
		const { body } = render(EmbedView, { props: props() });
		expect(body).toContain('Manual');
		expect(body).toContain('Automatic');
		expect(body).toContain('Test in manual mode');
		expect(body).toContain('Testing never');
		expect(body).toContain('open-in-libredev.svg');
		expect(body).toContain('alt="Open in LibreDev button"');
		expect(body).toContain('Copy button Markdown');
		expect(body).toContain('readonly');
	});

	it('exposes loading, validation error, and diagnostic states to assistive technology', () => {
		const { body } = render(EmbedView, {
			props: props({
				evaluating: true,
				evaluationError: 'Validation service unavailable',
				errors: { global: 'The template default is invalid.' },
				warnings: [
					{
						severity: 'warning',
						field: 'region',
						code: 'unresolved_reference',
						message: 'The region default could not be resolved.',
					},
				],
			}),
		});
		expect(body).toContain('Validating parameters…');
		expect(body).toContain('Parameter validation unavailable');
		expect(body).toContain('Validation service unavailable');
		expect(body).toContain('Parameter validation errors');
		expect(body).toContain('The template default is invalid.');
		expect(body).toContain('Parameter diagnostics');
		expect(body).toContain('The region default could not be resolved.');
		expect(body).toContain('role="status"');
		expect(body).toContain('role="alert"');
		expect(body).toContain('aria-live="polite"');
	});
});
