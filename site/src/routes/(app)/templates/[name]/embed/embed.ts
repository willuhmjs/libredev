import { parameterBaseline, type ParameterDescriptor } from '$lib/api/parameters';

/** The static, LibreDev-owned image used by the copied Markdown button. */
export const EMBED_ASSET_PATH = '/open-in-libredev.svg';
export const EMBED_ALT_TEXT = 'Open in LibreDev';
export const EMBED_IMAGE_ALT_TEXT = 'Open in LibreDev button';
export const EMBED_PARAMETER_PREFIX = 'param.';

export type EmbedMode = 'manual' | 'auto';

/**
 * The small descriptor shape needed to serialize a creation value. Sensitive
 * and ephemeral values are deliberately excluded: an embed is a portable
 * URL, not a credential store or a place to persist one-shot values.
 */
export type EmbedParameterDescriptor = Pick<
	ParameterDescriptor,
	'name' | 'default' | 'sensitive' | 'ephemeral'
>;

export interface EmbedButtonUrlOptions {
	/** Absolute deployment origin. Userinfo, query, and fragment are removed. */
	origin: string;
	/** Resolved same-origin path for the existing workspace-creation route. */
	workspacePath: string;
	/** Canonical organization id from the resolved template row. */
	organizationId: string;
	/** Canonical template id from the resolved row (an id pin, not a name guess). */
	templateId: string;
	mode: EmbedMode;
	descriptors?: readonly EmbedParameterDescriptor[];
	values?: Readonly<Record<string, string>>;
}

export interface EmbedClipboard {
	writeText(text: string): Promise<void>;
}

/** Defense in depth for schemas which accidentally omit the sensitive flag. */
function isCredentialName(name: string): boolean {
	const normalized = name.toLowerCase().replace(/[^a-z0-9]/g, '');
	return (
		/(?:password|passwd|secret|token|apikey|accesskey|credential|authorization)/.test(
			normalized
		) || normalized === 'auth' || normalized.endsWith('auth')
	);
}

/**
 * Return the values which are safe and meaningful to put in an embed URL.
 * Explicit empty values are retained because clearing a default is meaningful;
 * untouched empty defaults are omitted. Hidden descriptors are not consulted,
 * so a value left behind by a conditional parameter cannot leak into a link.
 */
export function embedParameterValues(
	descriptors: readonly EmbedParameterDescriptor[],
	values: Readonly<Record<string, string>>
): Record<string, string> {
	const result: Record<string, string> = {};
	for (const descriptor of descriptors) {
		if (descriptor.sensitive || descriptor.ephemeral || isCredentialName(descriptor.name)) continue;
		const explicitlySet = Object.prototype.hasOwnProperty.call(values, descriptor.name);
		const value = explicitlySet
			? values[descriptor.name]
			: parameterBaseline(descriptor, null);
		if (value === undefined || (value === '' && !explicitlySet)) continue;
		result[descriptor.name] = value;
	}
	return result;
}

/** Strip userinfo and any other non-origin deployment details. */
function deploymentOrigin(origin: string): string {
	const url = new URL(origin);
	url.username = '';
	url.password = '';
	return url.origin;
}

/** Sanitize a destination before it is placed in portable Markdown. */
function safeMarkdownButtonUrl(origin: string, buttonUrl: string): string {
	const base = new URL(deploymentOrigin(origin));
	const target = new URL(buttonUrl, base);
	if (target.origin !== base.origin) {
		throw new Error('The embed destination must use the LibreDev origin.');
	}
	target.username = '';
	target.password = '';
	target.hash = '';
	for (const key of [...target.searchParams.keys()]) {
		if (isCredentialName(key)) target.searchParams.delete(key);
	}
	return target.toString();
}

/**
 * Build an absolute open-button URL without inheriting the current URL's
 * query string. In particular, never copy cookies, tokens, or other ambient
 * search parameters into the portable Markdown.
 */
export function buildEmbedButtonUrl({
	origin,
	workspacePath,
	organizationId,
	templateId,
	mode,
	descriptors = [],
	values = {},
}: EmbedButtonUrlOptions): string {
	if (!organizationId || !templateId) {
		throw new Error('An organization and template id are required for an embed URL.');
	}
	if (mode !== 'manual' && mode !== 'auto') {
		throw new Error('Unknown workspace creation mode.');
	}

	const base = new URL(deploymentOrigin(origin));
	const target = new URL(workspacePath, base);
	if (target.origin !== base.origin) {
		throw new Error('The workspace-creation destination must use the LibreDev origin.');
	}
	// Do not carry userinfo or a previous navigation's query/fragment forward.
	target.username = '';
	target.password = '';
	target.search = '';
	target.hash = '';
	target.searchParams.set('organization', organizationId);
	target.searchParams.set('template', templateId);
	target.searchParams.set('mode', mode);
	for (const [name, value] of Object.entries(embedParameterValues(descriptors, values))) {
		target.searchParams.set(`${EMBED_PARAMETER_PREFIX}${name}`, value);
	}
	return target.toString();
}

/**
 * Testing is a navigation to the manual creation form, never a create
 * mutation. The override is intentional even if the author selected auto.
 */
export function testEmbedButtonUrl(options: EmbedButtonUrlOptions): string {
	return buildEmbedButtonUrl({ ...options, mode: 'manual' });
}

function markdownDestination(value: string): string {
	// Parentheses are legal in URL paths but need escaping in Markdown
	// destinations. Percent-encoding them preserves the URL's meaning.
	return value.replace(/\\/g, '%5C').replace(/\(/g, '%28').replace(/\)/g, '%29');
}

/** Build copyable Markdown with an absolute, credential-free asset URL. */
export function buildEmbedMarkdown(origin: string, buttonUrl: string): string {
	const assetUrl = new URL(EMBED_ASSET_PATH, deploymentOrigin(origin)).toString();
	const safeButtonUrl = safeMarkdownButtonUrl(origin, buttonUrl);
	const assetDestination = markdownDestination(assetUrl);
	const buttonDestination = markdownDestination(safeButtonUrl);
	return `[![${EMBED_ALT_TEXT}](${assetDestination})](${buttonDestination})`;
}

/**
 * Clipboard writes are best-effort. The view always keeps the Markdown in a
 * readonly textarea, so `false` gives the author an explicit manual fallback.
 */
export async function copyEmbedMarkdown(
	markdown: string,
	clipboard: EmbedClipboard | undefined
): Promise<boolean> {
	if (!clipboard) return false;
	try {
		await clipboard.writeText(markdown);
		return true;
	} catch {
		return false;
	}
}
