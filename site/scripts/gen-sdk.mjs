#!/usr/bin/env node
// Generates site/src/lib/api/types.gen.ts from the repository-root
// openapi.json snapshot (spec 16 section 4.1, spec 33 R2.2).
//
// WARNING: `types.gen.ts` is currently hand-maintained; running this emitter
// replaces it with snapshot-derived types that fail `pnpm run check` in ~86
// existing usages (free-form snapshot objects replace named shapes). Do not
// commit its output until an FE reconcile pass lands (tracked in STATUS).
//
// Dependency-free by design: `node scripts/gen-sdk.mjs` runs anywhere the
// repo is checked out, with no package install. The snapshot is produced by
// `cargo run -p xtask -- openapi --write`; this script only consumes it.
// Output is deterministic: schemas and fields are emitted in sorted order,
// so a rerun on the same snapshot produces byte-identical bytes and CI can
// diff-check the generated file like the snapshot itself.
//
// Generation follows spec 16: types only (the site layers its own fetch
// helpers on top), enums as string-literal unions, OpenAPI 3.1 nullable
// unions as `T | null`.

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const siteRoot = resolve(here, '..');
const repoRoot = resolve(siteRoot, '..');
const snapshotPath = join(repoRoot, 'openapi.json');
const outPath = join(siteRoot, 'src', 'lib', 'api', 'types.gen.ts');

const INDENT = '\t';

/** Emit stable, review-friendly output regardless of key insertion order. */
function sortedEntries(obj) {
	return Object.entries(obj ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
}

function fail(message) {
	console.error(`gen-sdk: ${message}`);
	process.exit(1);
}

const raw = readSnapshot();
function readSnapshot() {
	let text;
	try {
		text = readFileSync(snapshotPath, 'utf8');
	} catch (error) {
		fail(
			`cannot read ${snapshotPath} (${error.code}); run \`cargo run -p xtask -- openapi --write\` first`
		);
	}
	const doc = JSON.parse(text);
	if (!doc.components?.schemas || Object.keys(doc.components.schemas).length === 0) {
		fail(
			`${snapshotPath} has no schemas (pre-generation placeholder?); run \`cargo run -p xtask -- openapi --write\` first`
		);
	}
	return doc;
}

const schemas = raw.components.schemas;

/** Convert a schema name into a valid TS identifier. */
function typeName(name) {
	const safe = name.replace(/[^A-Za-z0-9_$]/g, '_');
	return /^[0-9]/.test(safe) ? `_${safe}` : safe;
}

/** Map a JSON schema node to a TypeScript type expression. */
function tsType(schema) {
	if (schema === undefined || schema === null) return 'JsonValue';
	if (schema.$ref) return typeName(schema.$ref.split('/').pop());
	if (Array.isArray(schema.allOf) && schema.allOf.length === 1) return tsType(schema.allOf[0]);
	if (Array.isArray(schema.anyOf)) return union(schema.anyOf.map(tsType));
	if (Array.isArray(schema.oneOf)) return union(schema.oneOf.map(tsType));
	if (Array.isArray(schema.enum)) return union(schema.enum.map(lit));
	if (schema.type === undefined) {
		// `{}` with no constraints, or `{type: "object",
		// additionalProperties: true}` (the snapshot's free-form marker).
		if (schema.additionalProperties === true && !schema.properties) {
			return 'Record<string, JsonValue>';
		}
		if (schema.properties) return inlineObject(schema);
		return 'JsonValue';
	}
	const types = Array.isArray(schema.type) ? schema.type : [schema.type];
	const parts = types.filter((t) => t !== 'null').map((t) => mapSingleType(t, schema));
	if (types.length > parts.length) parts.push('null');
	return union(parts.length > 0 ? parts : ['never']);
}

/** Enum literal in the site's single-quote style. */
function lit(value) {
	return value === null ? 'null' : `'${value}'`;
}

function mapSingleType(type, schema) {
	switch (type) {
		case 'string':
			return Array.isArray(schema.enum) ? union(schema.enum.map(lit)) : 'string';
		case 'integer':
		case 'number':
			return 'number';
		case 'boolean':
			return 'boolean';
		case 'array':
			return `${wrapItem(tsType(schema.items))}[]`;
		case 'object':
			if (schema.properties) return inlineObject(schema);
			return 'Record<string, JsonValue>';
		default:
			return 'JsonValue';
	}
}

function wrapItem(item) {
	// Union member inside `[]` needs parentheses to bind.
	return item.includes('|') ? `(${item})` : item;
}

function inlineObject(schema) {
	const parts = sortedEntries(schema.properties).map(
		([key, value]) => `${propKey(key)}: ${tsType(value)}`
	);
	return parts.length > 0 ? `{ ${parts.join('; ')} }` : 'Record<string, JsonValue>';
}

function union(parts) {
	const unique = [...new Set(parts)];
	return unique.length === 0 ? 'never' : unique.join(' | ');
}

function propKey(key) {
	return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key) ? key : JSON.stringify(key);
}

/** Top-level emission: interface for objects, alias for everything else. */
function emitSchema(name, schema) {
	const id = typeName(name);
	const description = schema.description ? `/** ${oneLine(schema.description)} */\n` : '';
	if (schema.type === 'object' || (schema.properties && !schema.type)) {
		const required = new Set(Array.isArray(schema.required) ? schema.required : []);
		const props = sortedEntries(schema.properties).map(
			([key, value]) => `${INDENT}${propKey(key)}${required.has(key) ? '' : '?'}: ${tsType(value)};`
		);
		return `${description}export interface ${id} {\n${props.join('\n')}\n}\n`;
	}
	if (Array.isArray(schema.enum)) {
		return `${description}export type ${id} = ${union(schema.enum.map(lit))};\n`;
	}
	return `${description}export type ${id} = ${tsType(schema)};\n`;
}

function oneLine(text) {
	return String(text).replace(/\s+/g, ' ').trim();
}

const lines = [
	'/** Wire DTOs for the libredev control plane API. */',
	'/** GENERATED by site/scripts/gen-sdk.mjs from the repository-root openapi.json.',
	' *  Do not edit by hand: regenerate with `pnpm --dir site gen:sdk` after',
	' *  `cargo run -p xtask -- openapi --write`. */',
	'',
	'export type JsonValue =',
	'\t| string',
	'\t| number',
	'\t| boolean',
	'\t| null',
	'\t| JsonValue[]',
	'\t| { [key: string]: JsonValue };',
	'',
	'/** Cursor pagination envelope (spec 16 section 2.1); empty lists are []. */',
	'export interface Page<T> {',
	`${INDENT}items: T[];`,
	`${INDENT}next_cursor: string | null;`,
	'}',
	'',
];

for (const [name, schema] of sortedEntries(schemas)) {
	lines.push(emitSchema(name, schema));
}

const output = `${lines
	.join('\n')
	.replace(/\n{3,}/g, '\n\n')
	.trimEnd()}\n`;
writeFileSync(outPath, output, 'utf8');
const count = Object.keys(schemas).length;
console.log(`gen-sdk: wrote ${outPath} (${count} schemas)`);
