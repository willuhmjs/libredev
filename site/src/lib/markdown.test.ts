import { describe, expect, it } from 'vitest';
import { renderSanitizedMarkdown, stripFrontmatter } from './markdown';

describe('stripFrontmatter', () => {
	it('removes YAML frontmatter without rendering its metadata', () => {
		const readme = `---
title: Example template
tags:
  - terraform
  - docs
---
# Usage

Deploy the example.`;

		expect(stripFrontmatter(readme)).toBe('# Usage\n\nDeploy the example.');
	});

	it('handles BOM and CRLF frontmatter', () => {
		expect(stripFrontmatter('\uFEFF---\r\ntitle: Example\r\n---\r\n# Hello\r\n')).toBe(
			'# Hello\r\n'
		);
	});

	it('leaves Markdown horizontal rules and ordinary text unchanged', () => {
		const markdown = '# Title\n\n---\n\nBody';
		expect(stripFrontmatter(markdown)).toBe(markdown);
	});

	it('keeps malformed frontmatter readable instead of throwing', () => {
		const markdown = '---\ntitle: [unterminated\n---\n# Usage';
		expect(() => stripFrontmatter(markdown)).not.toThrow();
		expect(stripFrontmatter(markdown)).toContain('# Usage');
	});
});

describe('renderSanitizedMarkdown', () => {
	it('renders GitHub-flavored Markdown elements', () => {
		const html = renderSanitizedMarkdown(
			'# Heading\n\n- one\n- two\n\n| A | B |\n| - | - |\n| 1 | 2 |\n\n`code`'
		);

		expect(html).toContain('<h1>Heading</h1>');
		expect(html).toContain('<ul>');
		expect(html).toContain('<table>');
		expect(html).toContain('<code>code</code>');
	});

	it('removes scripts, event handlers, embeds, and dangerous URLs', () => {
		const html = renderSanitizedMarkdown(`# Safe

<script>alert(1)</script>
<img src="https://example.com/image.png" onerror="alert(1)">
<a href="javascript:alert(1)" onclick="alert(1)">bad link</a>
<a href="jav&#x61;script:alert(1)">encoded link</a>
<iframe src="https://example.com"></iframe>
<img src="data:text/html,<script>alert(1)</script>">
`);

		expect(html).toContain('<h1>Safe</h1>');
		expect(html).toContain('src="https://example.com/image.png"');
		expect(html).toContain('bad link');
		expect(html).not.toMatch(/<script|<iframe|onerror|onclick|javascript:|data:text\/html/i);
	});

	it('keeps safe links and relative image sources', () => {
		const html = renderSanitizedMarkdown(
			'[Documentation](https://example.com/docs)\n\n![Diagram](./diagram.png)'
		);

		expect(html).toContain('href="https://example.com/docs"');
		expect(html).toContain('src="./diagram.png"');
		expect(html).toContain('alt="Diagram"');
	});

	it('does not allow protocol-relative or raw HTML event attributes', () => {
		const html = renderSanitizedMarkdown(
			'<a href="//example.com" target="_blank">external</a><span style="color:red">text</span>'
		);

		expect(html).toContain('>external</a>');
		expect(html).not.toContain('href=');
		expect(html).not.toContain('target=');
		expect(html).not.toContain('style=');
	});
});
