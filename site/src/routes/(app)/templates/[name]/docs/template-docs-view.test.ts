import { render } from 'svelte/server';
import { describe, expect, it } from 'vitest';
import TemplateDocsView from './template-docs-view.svelte';

describe('TemplateDocsView', () => {
	it('renders the active version README without frontmatter or executable HTML', () => {
		const { body } = render(TemplateDocsView, {
			props: {
				versionName: 'v2',
				readme: `---
title: Metadata must not appear
---
# Deploy guide

<img src="https://example.com/diagram.png" onerror="alert(1)">
<script>alert(1)</script>
`,
			},
		});

		expect(body).toContain('README.md');
		expect(body).toContain('Active version');
		expect(body).toContain('v2');
		expect(body).toContain('<h1>Deploy guide</h1>');
		expect(body).toContain('src="https://example.com/diagram.png"');
		expect(body).not.toContain('Metadata must not appear');
		expect(body).not.toMatch(/<script|onerror|alert\(1\)/i);
	});

	it('shows an honest empty state for a version without a README', () => {
		const { body } = render(TemplateDocsView, {
			props: { readme: '', versionName: 'v1' },
		});

		expect(body).toContain('This version does not include README documentation.');
	});
});
