import frontMatter from 'front-matter';
import { marked } from 'marked';
import sanitizeHtml from 'sanitize-html';

/**
 * Remove YAML frontmatter from a README while leaving ordinary Markdown,
 * including horizontal rules, untouched. Invalid frontmatter is returned as
 * Markdown rather than making the whole documentation page unavailable.
 */
export function stripFrontmatter(markdown: string): string {
	try {
		return frontMatter(markdown).body;
	} catch {
		return markdown;
	}
}

const allowedTags = [...sanitizeHtml.defaults.allowedTags, 'img'];

/** Render GitHub-flavored Markdown through a conservative HTML allowlist. */
export function renderSanitizedMarkdown(markdown: string): string {
	const html = marked.parse(markdown, { async: false, gfm: true });
	return sanitizeHtml(html, {
		allowedTags,
		allowedAttributes: {
			a: ['href', 'title'],
			img: ['src', 'alt', 'title', 'width', 'height', 'loading'],
		},
		allowedSchemes: ['http', 'https', 'mailto', 'tel'],
		allowedSchemesByTag: {
			img: ['http', 'https'],
		},
		allowProtocolRelative: false,
	});
}
