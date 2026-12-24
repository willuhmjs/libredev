import type { TemplateSource, TemplateSourceFile, TemplateVersionRecord } from './api/templates';

/** The server orders versions by created_at, then name, ascending. */
function compareNames(left: string, right: string): number {
	return left < right ? -1 : left > right ? 1 : 0;
}

function orderedTemplateVersions(
	versions: TemplateVersionRecord[],
	current: TemplateVersionRecord
): TemplateVersionRecord[] {
	return versions
		.filter((version) => version.template_id === current.template_id)
		.slice()
		.sort((left, right) => {
			const time = Date.parse(left.created_at) - Date.parse(right.created_at);
			return time || compareNames(left.name, right.name);
		});
}

/**
 * All versions before `current` in the actual server ordering, oldest first.
 * Foreign-template rows and an unknown current id produce an empty list.
 */
export function templateVersionPredecessors(
	versions: TemplateVersionRecord[],
	current: TemplateVersionRecord
): TemplateVersionRecord[] {
	const ordered = orderedTemplateVersions(versions, current);
	const position = ordered.findIndex((version) => version.id === current.id);
	return position > 0 ? ordered.slice(0, position) : [];
}

/** The immediate predecessor, or `undefined` for the first/unknown version. */
export function previousTemplateVersion(
	versions: TemplateVersionRecord[],
	current: TemplateVersionRecord
): TemplateVersionRecord | undefined {
	return templateVersionPredecessors(versions, current).at(-1);
}

export type TemplateSourceDiffLineKind = 'context' | 'addition' | 'deletion';

export interface TemplateSourceDiffLine {
	kind: TemplateSourceDiffLineKind;
	previousLine: number | null;
	currentLine: number | null;
	/** Display content. Likely secret assignments are redacted here. */
	content: string;
}

export interface TemplateSourceFileDiff {
	path: string;
	status: 'added' | 'removed' | 'modified' | 'unchanged';
	lines: TemplateSourceDiffLine[];
}

const SENSITIVE_NAME =
	/(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)/i;
const SENSITIVE_ASSIGNMENT = /^(\s*(?:export\s+)?["']?([A-Za-z0-9_.-]+)["']?\s*(?:=|:)\s*)(.*)$/;
const PRIVATE_KEY_BEGIN = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const PRIVATE_KEY_END = /-----END [A-Z0-9 ]*PRIVATE KEY-----/;

/**
 * Redact a likely sensitive assignment for display only. This is deliberately
 * conservative about names, not a claim that arbitrary source is secret-free.
 * The retained-source endpoint remains the authorization boundary.
 */
export function redactSensitiveSourceLine(line: string): string {
	if (PRIVATE_KEY_BEGIN.test(line)) {
		return '-----BEGIN PRIVATE KEY----- ***REDACTED***';
	}
	if (PRIVATE_KEY_END.test(line)) {
		return '-----END PRIVATE KEY----- ***REDACTED***';
	}
	const assignment = line.match(SENSITIVE_ASSIGNMENT);
	if (assignment && SENSITIVE_NAME.test(assignment[2])) {
		return `${assignment[1]}***REDACTED***`;
	}
	return line;
}

function sourceLines(content: string): string[] {
	return content.length === 0 ? [] : content.split('\n');
}

/** Redact a complete side of a diff so private-key bodies cannot leak. */
function redactSensitiveSourceLines(content: string): string[] {
	let inPrivateKeyBlock = false;
	return sourceLines(content).map((line) => {
		if (inPrivateKeyBlock) {
			if (PRIVATE_KEY_END.test(line)) inPrivateKeyBlock = false;
			return '***REDACTED***';
		}
		if (PRIVATE_KEY_BEGIN.test(line)) {
			inPrivateKeyBlock = !PRIVATE_KEY_END.test(line);
		}
		return redactSensitiveSourceLine(line);
	});
}

function rawLine(
	kind: TemplateSourceDiffLineKind,
	previousLine: number | null,
	currentLine: number | null,
	content: string
): TemplateSourceDiffLine {
	return { kind, previousLine, currentLine, content };
}

/** A bounded LCS diff, with a linear fallback for unusually large files. */
function diffContents(previousContent: string, currentContent: string): TemplateSourceDiffLine[] {
	const previous = sourceLines(previousContent);
	const current = sourceLines(currentContent);
	const columns = current.length + 1;
	const cells = (previous.length + 1) * columns;

	if (cells > 1_000_000) {
		let prefix = 0;
		while (
			prefix < previous.length &&
			prefix < current.length &&
			previous[prefix] === current[prefix]
		) {
			prefix += 1;
		}
		let suffix = 0;
		while (
			suffix < previous.length - prefix &&
			suffix < current.length - prefix &&
			previous[previous.length - 1 - suffix] === current[current.length - 1 - suffix]
		) {
			suffix += 1;
		}
		const lines: TemplateSourceDiffLine[] = [];
		for (let index = 0; index < prefix; index += 1) {
			lines.push(rawLine('context', index + 1, index + 1, previous[index]));
		}
		for (let index = prefix; index < previous.length - suffix; index += 1) {
			lines.push(rawLine('deletion', index + 1, null, previous[index]));
		}
		for (let index = prefix; index < current.length - suffix; index += 1) {
			lines.push(rawLine('addition', null, index + 1, current[index]));
		}
		for (let index = 0; index < suffix; index += 1) {
			const previousIndex = previous.length - suffix + index;
			const currentIndex = current.length - suffix + index;
			lines.push(rawLine('context', previousIndex + 1, currentIndex + 1, previous[previousIndex]));
		}
		return lines;
	}

	const table = new Uint32Array(cells);
	const at = (previousIndex: number, currentIndex: number) =>
		previousIndex * columns + currentIndex;
	for (let previousIndex = previous.length - 1; previousIndex >= 0; previousIndex -= 1) {
		for (let currentIndex = current.length - 1; currentIndex >= 0; currentIndex -= 1) {
			table[at(previousIndex, currentIndex)] =
				previous[previousIndex] === current[currentIndex]
					? table[at(previousIndex + 1, currentIndex + 1)] + 1
					: Math.max(
							table[at(previousIndex + 1, currentIndex)],
							table[at(previousIndex, currentIndex + 1)]
						);
		}
	}

	const lines: TemplateSourceDiffLine[] = [];
	let previousIndex = 0;
	let currentIndex = 0;
	while (previousIndex < previous.length || currentIndex < current.length) {
		if (
			previousIndex < previous.length &&
			currentIndex < current.length &&
			previous[previousIndex] === current[currentIndex]
		) {
			lines.push(rawLine('context', previousIndex + 1, currentIndex + 1, previous[previousIndex]));
			previousIndex += 1;
			currentIndex += 1;
		} else if (
			currentIndex < current.length &&
			(previousIndex === previous.length ||
				table[at(previousIndex, currentIndex + 1)] > table[at(previousIndex + 1, currentIndex)])
		) {
			lines.push(rawLine('addition', null, currentIndex + 1, current[currentIndex]));
			currentIndex += 1;
		} else {
			lines.push(rawLine('deletion', previousIndex + 1, null, previous[previousIndex]));
			previousIndex += 1;
		}
	}
	return lines;
}

/** Compare two retained-file lists by path and then by line. */
export function diffTemplateSourceFiles(
	previousFiles: TemplateSourceFile[],
	currentFiles: TemplateSourceFile[]
): TemplateSourceFileDiff[] {
	const previousByPath = new Map(previousFiles.map((file) => [file.path, file]));
	const currentByPath = new Map(currentFiles.map((file) => [file.path, file]));
	const paths = [...new Set([...previousByPath.keys(), ...currentByPath.keys()])].sort(
		compareNames
	);

	return paths.map((path) => {
		const previous = previousByPath.get(path);
		const current = currentByPath.get(path);
		const status: TemplateSourceFileDiff['status'] = !previous
			? 'added'
			: !current
				? 'removed'
				: previous.content === current.content
					? 'unchanged'
					: 'modified';
		const previousDisplay = redactSensitiveSourceLines(previous?.content ?? '');
		const currentDisplay = redactSensitiveSourceLines(current?.content ?? '');
		const lines = diffContents(previous?.content ?? '', current?.content ?? '').map((line) => {
			const displayContent =
				line.kind === 'addition'
					? line.currentLine === null
						? ''
						: currentDisplay[line.currentLine - 1]
					: line.previousLine === null
						? ''
						: previousDisplay[line.previousLine - 1];
			return { ...line, content: displayContent ?? '***REDACTED***' };
		});
		return { path, status, lines };
	});
}

/** Compare the complete retained-source replies for two versions. */
export function diffTemplateSources(
	previous: TemplateSource,
	current: TemplateSource
): TemplateSourceFileDiff[] {
	return diffTemplateSourceFiles(previous.files, current.files);
}
