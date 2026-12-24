/**
 * Client-side mirror of the audit `q` search grammar implemented in
 * `crates/libredev-server/src/audit/api.rs` (`parse_search_query` +
 * `apply_filter`). Terms are whitespace-separated `key:value` (or `key=value`)
 * pairs; a value containing whitespace is single- or double-quoted and may
 * backslash-escape characters. Validating here keeps typos from surfacing as
 * opaque server 400s and gives the audit page real apply/clear semantics.
 */

/** Filter keys the server's `q` grammar accepts (see `apply_filter`). */
export const AUDIT_FILTER_KEYS = [
	'resource_type',
	'resource_id',
	'resource_target',
	'action',
	'username',
	'user',
	'me',
	'email',
	'organization',
	'date_from',
	'date_to',
	'build_reason',
	'request_id',
] as const;

export type AuditFilterKey = (typeof AUDIT_FILTER_KEYS)[number];

/** Wire names `action:` accepts (the server's `AuditAction::ALL`). */
export const AUDIT_ACTION_NAMES = [
	'create',
	'write',
	'delete',
	'start',
	'stop',
	'login',
	'logout',
	'register',
	'request_password_reset',
] as const;

export interface AuditFilterTerm {
	key: AuditFilterKey;
	value: string;
}

export type AuditFilterParse =
	{ ok: true; terms: AuditFilterTerm[] } | { ok: false; error: string };

function isAuditFilterKey(key: string): key is AuditFilterKey {
	return (AUDIT_FILTER_KEYS as readonly string[]).includes(key);
}

/** Matches what the server feeds to `DateTime::parse_from_rfc3339`. */
const RFC3339 = /^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?([Zz]|[+-]\d{2}:\d{2})$/;

/** Tokenize exactly like the server grammar, reporting the first failure. */
function tokenize(
	raw: string
): { terms: Array<{ key: string; value: string }> } | { error: string } {
	const terms: Array<{ key: string; value: string }> = [];
	let index = 0;
	while (index < raw.length) {
		while (index < raw.length && /\s/.test(raw[index])) index += 1;
		if (index >= raw.length) break;
		let key = '';
		while (index < raw.length && !/[\s:=]/.test(raw[index])) {
			key += raw[index];
			index += 1;
		}
		if (!key) return { error: 'Each term is key:value — expected a filter name.' };
		let value = '';
		if (raw[index] === ':' || raw[index] === '=') {
			index += 1;
			const quote = raw[index];
			if (quote === '"' || quote === "'") {
				index += 1;
				let closed = false;
				while (index < raw.length) {
					const character = raw[index];
					if (character === '\\' && index + 1 < raw.length) {
						index += 1;
						value += raw[index];
						index += 1;
						continue;
					}
					if (character === quote) {
						index += 1;
						closed = true;
						break;
					}
					value += character;
					index += 1;
				}
				if (!closed) return { error: `Unterminated quoted value after “${key}:”.` };
				if (index < raw.length && !/\s/.test(raw[index])) {
					return { error: 'Expected whitespace after a quoted value.' };
				}
			} else {
				while (index < raw.length && !/\s/.test(raw[index])) {
					if (raw[index] === '\\' && index + 1 < raw.length) index += 1;
					value += raw[index];
					index += 1;
				}
			}
		}
		terms.push({ key, value });
	}
	return { terms };
}

/**
 * Parse and validate a filter draft against the server grammar. A blank
 * draft parses to zero terms, which is how “clear the filter” is applied.
 */
export function parseAuditFilterQuery(raw: string): AuditFilterParse {
	const tokenized = tokenize(raw);
	if ('error' in tokenized) return { ok: false, error: tokenized.error };
	const terms: AuditFilterTerm[] = [];
	for (const { key, value } of tokenized.terms) {
		if (!isAuditFilterKey(key)) {
			return {
				ok: false,
				error: `Unknown filter “${key}”. Supported filters: ${AUDIT_FILTER_KEYS.join(', ')}.`,
			};
		}
		if (key === 'me') {
			if (value && !['true', 'false', '1', '0'].includes(value)) {
				return { ok: false, error: 'The me filter expects true or false.' };
			}
		} else if (!value) {
			return { ok: false, error: `The ${key} filter needs a value, e.g. ${key}:value.` };
		} else if (key === 'action' && !(AUDIT_ACTION_NAMES as readonly string[]).includes(value)) {
			return {
				ok: false,
				error: `Unknown action “${value}”. Expected one of: ${AUDIT_ACTION_NAMES.join(', ')}.`,
			};
		} else if ((key === 'date_from' || key === 'date_to') && !RFC3339.test(value)) {
			return {
				ok: false,
				error: `The ${key} filter expects an RFC 3339 timestamp, e.g. 2026-01-01T00:00:00Z.`,
			};
		}
		terms.push({ key, value });
	}
	return { ok: true, terms };
}

function quoteFilterValue(value: string): string {
	if (value && !/[\s"\\]/.test(value)) return value;
	return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/** Render parsed terms into one canonical `q` string (whitespace collapses). */
export function formatAuditFilterQuery(terms: readonly AuditFilterTerm[]): string {
	return terms
		.map((term) =>
			term.key === 'me' && !term.value ? 'me' : `${term.key}:${quoteFilterValue(term.value)}`
		)
		.join(' ');
}
