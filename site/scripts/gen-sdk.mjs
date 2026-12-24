#!/usr/bin/env node
// Generates site/src/lib/api/types.gen.ts from the repository-root
// openapi.json snapshot (spec 16 section 4.1, spec 33 R2.2).
//
// The emitted file has two sections:
//
//  1. Snapshot schemas: every `components.schemas` entry of openapi.json,
//     emitted as interfaces/aliases. `crates/xtask/src/surface.rs` prunes
//     the snapshot to what mounted paths reference, so DTOs behind routes
//     the API lane still documents as free-form (`Res::Freeform`) or served
//     from server-local views are absent there.
//  2. The export compatibility map (EXPORT_ALIASES / COMPAT_SHAPES below):
//     the consumer-facing names the site and e2e suites import that the
//     snapshot does not (yet) carry. Aliases re-export a snapshot schema
//     under the consumer name; shapes mirror their pinned Rust source
//     field-for-field with a provenance comment. Drop an entry once
//     `cargo run -p xtask -- openapi --write` emits the schema itself.
//
// The script self-check: it scans site/src and e2e for `types.gen` imports
// and fails if any imported name would be missing from the output, so this
// file can never again silently drop a live consumer import.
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

import { readFileSync, writeFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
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

/**
 * True when a schema node imposes no structural constraint (only metadata
 * such as `description`). utoipa emits these as inert `allOf` members in
 * front of the real payload member; they must not collapse the parent to
 * `JsonValue`.
 */
function isNoopSchema(node) {
	if (node === null || typeof node !== 'object') return false;
	const metadataOnly = new Set([
		'description',
		'title',
		'deprecated',
		'readOnly',
		'writeOnly',
		'default',
		'examples',
		'format',
		'nullable',
	]);
	return Object.keys(node).every((key) => metadataOnly.has(key));
}

/**
 * Merge an `allOf` into a single structural schema: metadata-only members
 * are dropped, object members have `properties`/`required` combined, and a
 * free-form member (`additionalProperties: true`, no properties) is carried
 * so emitters can widen to `Record<string, JsonValue>` if needed. Mixed
 * `$ref`/scalar members fall back to an intersection at emission time and
 * are handled by `tsType` directly.
 */
function mergeAllOf(schema) {
	const parts = (schema.allOf ?? []).filter((part) => !isNoopSchema(part));
	if (parts.length === 0) return {};
	if (parts.length === 1) return parts[0];
	const properties = {};
	const required = [];
	let freeform = false;
	let hasRef = false;
	let description;
	for (const part of parts) {
		if (part.$ref) hasRef = true;
		Object.assign(properties, part.properties ?? {});
		required.push(...(Array.isArray(part.required) ? part.required : []));
		if (part.additionalProperties === true && !part.properties) freeform = true;
		if (part.description && !description) description = part.description;
	}
	if (hasRef) return schema; // intersection fallback: leave as-is for tsType
	const merged = { properties, required };
	if (freeform) merged.additionalProperties = true;
	if (description) merged.description = description;
	return merged;
}

/** Collapse a top-level schema (`allOf` payloads) to its structural form. */
function normalizedSchema(schema) {
	if (Array.isArray(schema.allOf)) {
		const merged = mergeAllOf(schema);
		return { ...schema, ...merged };
	}
	return schema;
}

/** Map a JSON schema node to a TypeScript type expression. */
function tsType(schema) {
	if (schema === undefined || schema === null) return 'JsonValue';
	if (schema.$ref) return typeName(schema.$ref.split('/').pop());
	if (Array.isArray(schema.allOf)) {
		const parts = schema.allOf.filter((part) => !isNoopSchema(part));
		if (parts.length === 0) return 'JsonValue';
		if (parts.length === 1) return tsType(parts[0]);
		if (schema.properties || schema.type === 'object') {
			const merged = mergeAllOf(schema);
			if (merged.properties || merged.type === 'object') return tsType(merged);
		}
		return [...new Set(parts.map(tsType))].join(' & ');
	}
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
function emitSchema(name, rawSchema) {
	const schema = normalizedSchema(rawSchema);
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

// ---------------------------------------------------------------------------
// Export compatibility map
//
// Names the site and e2e suites import from this module that the pruned
// openapi.json snapshot does not (yet) carry: routes the API lane documents
// as free-form (`Res::Freeform` in crates/xtask/src/surface.rs) or responses
// built from server-local views. Two kinds:
//
//   * EXPORT_ALIASES: the snapshot already emits the shape under a different
//     name; re-export it under the consumer name.
//   * COMPAT_SHAPES: the shape is pinned to a Rust source file (named in the
//     entry's doc comment) and kept field-for-field current here until the
//     API lane registers the DTO in the snapshot. When a schema shows up in
//     openapi.json, delete the entry (the self-check below catches premature
//     removals).
//
// Every entry was reconciled against the delivered server code on
// 2026-12-23. Order below is curated (dependencies near their users) and
// therefore part of the deterministic output.
// ---------------------------------------------------------------------------

const EXPORT_ALIASES = [
	{
		name: 'WorkspaceAgent',
		target: 'Agent',
		note: 'Workspace agent (spec 16 catalog). The snapshot registers the DTO as `Agent`; the site consumes it under the `WorkspaceAgent` name (resources[].agents on the workspace payloads).',
	},
	{
		name: 'BuildTransition',
		target: 'Transition',
		note: 'What a build does to the workspace. Snapshot schema name is `Transition`.',
	},
];

const COMPAT_SHAPES = [
	{
		name: 'UserRole',
		body: `/**
 * Site-scoped role string ('member' | 'owner' on the wire,
 * \`authn/store.rs Role\` renamed lowercase); \`unknown\` keeps old payloads
 * readable the way the wire enums in this file do.
 */
export type UserRole = 'member' | 'owner' | 'unknown';`,
	},
	{
		name: 'UserView',
		body: `/** Compact user projection returned by /bootstrap (\`authn/handlers.rs UserView\`). */
export interface UserView {
	id: string;
	email: string;
	username: string;
	role: UserRole;
	status: UserStatus;
	created_at: string;
}`,
	},
	{
		name: 'BootstrapResponse',
		body: `/** \`POST /bootstrap\` (\`authn/handlers.rs BootstrapResponse\`). */
export interface BootstrapResponse {
	user: UserView;
	session_token: string;
}`,
	},
	{
		name: 'LocalBuildInfo',
		body: `/**
 * \`GET /buildinfo\` response, pinned to
 * \`crates/libredev-types/src/buildinfo.rs\` \`LocalBuildInfo\` field for field
 * (spec 17 section 2.8). Compile-time build identity plus the runtime
 * reachability URL; no update check lives behind this payload (air-gap C03),
 * and the older branded \`BuildInfo\`/\`GET /meta/build\` shape is not served.
 */
export interface LocalBuildInfo {
	version: string;
	/** Git commit sha, when the binary was built from a stamped checkout. */
	commit: string | null;
	/** RFC 3339 build timestamp, when the release build stamped one. */
	build_time: string | null;
	/** Whether the checkout had uncommitted changes at build time. */
	dirty: boolean;
	target_os: string;
	target_arch: string;
	agent_api_version: string;
	provisioner_api_version: string;
	external_url: string;
}`,
	},
	{
		name: 'BrandingSettings',
		body: `/**
 * Forward-compatible branding projection. \`+layout.ts\` fetches
 * \`/settings/branding\` tolerantly (the route is not yet mounted server-side;
 * it is absent from the surface table), so every field stays optional and
 * the shell falls back to its built-in defaults.
 */
export interface BrandingSettings {
	site_title?: string;
	logo_url?: string;
	docs_url?: string;
	service_banner?: { message: string; type?: string };
}`,
	},
	{
		name: 'AuthorizationCheck',
		body: `/**
 * App-facing permission check identity. \`queries/auth.ts\` translates this
 * to the wire \`authorization/api.rs CheckRequest\`
 * \`{ action, resource_type, resource_id? }\` at the API boundary; the app
 * keeps this friendlier shape (it names the field \`resource\`).
 */
export interface AuthorizationCheck {
	action: string;
	resource: string;
}`,
	},
	{
		name: 'AuthorizationResult',
		body: `/**
 * Translated \`authorization/api.rs CheckResponse\` (\`{ allow, reason }\`);
 * \`queries/auth.ts\` maps \`allow\` to \`allowed\` at the boundary.
 */
export interface AuthorizationResult {
	allowed: boolean;
	reason?: string;
}`,
	},
	{
		name: 'OrganizationRef',
		body: `/** Compact organization display object embedded in audit rows (\`organizations.rs OrganizationRef\`). */
export interface OrganizationRef {
	id: string;
	name: string;
	display_name: string;
}`,
	},
	{
		name: 'Organization',
		body: `/** Organization row as served by the delivered routes (\`users/model.rs OrganizationResponse\`). */
export interface Organization {
	id: string;
	name: string;
	display_name: string;
	description: string;
	icon: string;
	is_default: boolean;
	/** Roles granted to new members on join. */
	default_member_roles: string[];
	created_at: string;
	updated_at: string;
}`,
	},
	{
		name: 'CreateGroupRequest',
		body: `/** \`POST /organizations/{organization}/groups\` body (\`users/model.rs CreateGroupRequest\`). */
export interface CreateGroupRequest {
	name: string;
	display_name?: string;
	avatar_url?: string;
	/** Omitted and explicit \`null\` both leave the allowance unconfigured. */
	quota_allowance_credits?: number | null;
	quota_allowance_ms?: number | null;
}`,
	},
	{
		name: 'AuditAction',
		body: `/** Audited action (wire enum, \`audit.rs AuditAction\`; \`unknown\` for values newer than this client). */
export type AuditAction =
\t| 'create'
\t| 'write'
\t| 'delete'
\t| 'start'
\t| 'stop'
\t| 'login'
\t| 'logout'
\t| 'register'
\t| 'request_password_reset'
\t| 'unknown';`,
	},
	{
		name: 'AuditDiffField',
		body: `/** One changed field in an audit diff; \`secret\` masks the values (\`audit.rs AuditDiffField\`). */
export interface AuditDiffField {
	old: JsonValue | null;
	new: JsonValue | null;
	secret: boolean;
}`,
	},
	{
		name: 'AuditLog',
		body: `/** Audit row: \`audit/event.rs AuditEvent\` (\`GET /audit/logs\`), field-for-field with \`audit.rs AuditLog\` minus the \`skip\`-serializing columns. */
export interface AuditLog {
	id: string;
	request_id: string;
	time: string;
	ip: string;
	user_agent: string;
	resource_type: string;
	resource_id: string;
	resource_target: string;
	resource_icon: string;
	action: AuditAction;
	diff: Record<string, AuditDiffField>;
	status_code: number;
	additional_fields: JsonValue;
	description: string;
	resource_link: string;
	is_deleted: boolean;
	organization: OrganizationRef | null;
	user: UserRef | null;
}`,
	},
	{
		name: 'InsightsSummary',
		body: `/** \`GET /insights/usage\` (\`backfill/insights.rs InsightsSummary\`). */
export interface InsightsSummary {
	period_start: string;
	/** Period end (exclusive in every aggregate). */
	period_end: string;
	active_user_count: number;
	/** Live non-prebuild workspaces (current state, not period-scoped). */
	workspace_count: number;
}`,
	},
	{
		name: 'TokenKind',
		body: `/** Credential kind (wire enum, \`auth.rs TokenKind\`). */
export type TokenKind = 'session' | 'pat' | 'provisioner' | 'oauth_app' | 'unknown';`,
	},
	{
		name: 'Token',
		body: `/** Token row as served today (\`authn/handlers.rs TokenView\`). */
export interface Token {
	id: string;
	user_id: string;
	name: string;
	kind: TokenKind;
	scopes: string[];
	/** Concrete resource ids the token may reach; empty = unrestricted. */
	allowed_resources: string[];
	created_at: string;
	expires_at: string;
	last_used_at: string | null;
	revoked_at: string | null;
	/** Owner name, carried only by the fleet (\`include_all\`) listings. */
	username?: string;
}`,
	},
	{
		name: 'CreatedToken',
		body: `/** \`POST /users/me/tokens\` response: the one-time secret (\`authn/handlers.rs CreateTokenResponse\`). */
export interface CreatedToken {
	token: string;
}`,
	},
	{
		name: 'MfaRequiredFactor',
		body: `/** Deployment-wide second-factor requirement (\`mfa/mod.rs RequiredFactor\`, lowercase wire); \`null\` = policy off. */
export type MfaRequiredFactor = 'oidc' | 'passkey' | 'totp' | 'unknown' | null;`,
	},
	{
		name: 'MfaStatus',
		body: `/** Wire shape of \`GET /auth/mfa/status\` (\`mfa/handlers.rs MfaStatusView\`; readable with a pending session). */
export interface MfaStatus {
	totp_enabled: boolean;
	totp_staged: boolean;
	passkeys: number;
	recovery_codes_remaining: number;
	require_mfa: MfaRequiredFactor;
	passkey_only_when_enrolled: boolean;
}`,
	},
	{
		name: 'TotpEnrollment',
		body: `/** \`POST /auth/mfa/enroll\` (\`mfa/handlers.rs EnrollResponse\`): the \`otpauth://\` material for the authenticator app. */
export interface TotpEnrollment {
	otpauth_url: string;
	secret: string;
}`,
	},
	{
		name: 'MfaVerifyResponse',
		body: `/**
 * \`POST /auth/mfa/verify\` (\`mfa/handlers.rs VerifyResponse\`). A pending
 * session gains its real \`session_token\`; confirming a staged enrollment
 * returns the freshly minted single-use recovery codes. Either field can be
 * absent, never both on success.
 */
export interface MfaVerifyResponse {
	session_token?: string;
	recovery_codes?: string[];
}`,
	},
	{
		name: 'Passkey',
		body: `/** One registered discoverable credential (\`mfa/store.rs PasskeyView\`). */
export interface Passkey {
	id: string;
	nickname: string;
	transports: string[];
	discoverable: boolean;
	created_at: string;
	last_used_at: string | null;
}`,
	},
	{
		name: 'WebauthnCeremony',
		body: `/**
 * \`POST /auth/{passkey,webauthn/passkeys,mfa/passkey}/begin\`
 * (\`mfa/handlers.rs CeremonyResponse\`): the WebAuthn
 * \`PublicKeyCredentialRequestOptions\`/\`...CreationOptions\` JSON with its
 * single-use ceremony id.
 */
export interface WebauthnCeremony {
	challenge: JsonValue;
	ceremony_id: string;
}`,
	},
	{
		name: 'PasskeyAssertionRequest',
		body: `/** Body of \`POST /auth/passkey/finish\` and \`POST /auth/mfa/passkey/finish\` (\`mfa/handlers.rs AssertionRequest\`). */
export interface PasskeyAssertionRequest {
	ceremony_id: string;
	credential: JsonValue;
}`,
	},
	{
		name: 'PasskeyRegistrationFinishRequest',
		body: `/** Body of \`POST /auth/webauthn/passkeys/finish\` (\`mfa/handlers.rs RegisterFinishRequest\`). */
export interface PasskeyRegistrationFinishRequest {
	ceremony_id: string;
	credential: JsonValue;
	nickname: string;
	transports?: string[];
}`,
	},
	{
		name: 'SessionTokenResponse',
		body: `/** Body shared by the session-minting ceremony finishes (\`mfa/handlers.rs\`). */
export interface SessionTokenResponse {
	session_token: string;
}`,
	},
	{
		name: 'ResyncHint',
		body: `/**
 * Terminal \`event: resync\` frame payload of the realtime streams (spec 21
 * sections 2.2/2.5; \`realtime/sse.rs resync_frame\`/\`realtime/ws.rs\`). The
 * client refetches on receipt; fields are hints only. The WS transport
 * carries \`retry_after\` in seconds.
 */
export interface ResyncHint {
	reason?: string;
	retry_after?: string;
}`,
	},
];

const compatShapeNames = new Set([
	...EXPORT_ALIASES.map((entry) => entry.name),
	...COMPAT_SHAPES.map((entry) => entry.name),
]);

/** Self-check 1: an alias may only point at a name this module exports. */
function validateAliases(snapshotIds) {
	for (const { name, target } of EXPORT_ALIASES) {
		if (snapshotIds.has(target) || compatShapeNames.has(target)) continue;
		fail(`export alias ${name} -> ${target}: ${target} is not exported by the generated module`);
	}
}

/**
 * Self-check 2: every `import type {...} from '.../types.gen'` in site/src
 * and e2e must resolve against the generated exports. This is the guard
 * that turns "generator dropped a live name" from 92 downstream checker
 * errors into one clear generation-time failure.
 */
function checkConsumerImports(exportedNames) {
	const importPattern =
		/import\s+(?:type\s+)?\{([^}]*)\}\s*from\s*['"][^'"]*types\.gen(?:\.ts)?['"]/g;
	const walk = (dir) => {
		const found = [];
		for (const entry of readdirSync(dir)) {
			if (entry === 'node_modules' || entry === 'test-results' || entry === '.svelte-kit') {
				continue;
			}
			const path = join(dir, entry);
			if (statSync(path).isDirectory()) found.push(...walk(path));
			else if (/\.(?:ts|svelte)$/.test(entry)) found.push(path);
		}
		return found;
	};
	const roots = [join(siteRoot, 'src'), join(repoRoot, 'e2e')];
	const missing = new Map();
	for (const root of roots) {
		let files;
		try {
			files = walk(root);
		} catch {
			continue; // e2e absent (e.g. site-only checkout): nothing to check
		}
		for (const file of files) {
			const text = readFileSync(file, 'utf8');
			for (const match of text.matchAll(importPattern)) {
				for (const clause of match[1].split(',')) {
					const name = clause.split(/\s+as\s+/)[0].trim();
					if (!name) continue;
					if (!exportedNames.has(name)) {
						if (!missing.has(name)) missing.set(name, []);
						missing.get(name).push(relative(repoRoot, file));
					}
				}
			}
		}
	}
	if (missing.size > 0) {
		const report = [...missing]
			.map(([name, importers]) => `  ${name} <- ${importers.join(', ')}`)
			.join('\n');
		fail(
			`consumers import names the generator does not export (add an EXPORT_ALIASES/COMPAT_SHAPES entry or fix the importers):\n${report}`
		);
	}
}

function compatEntryText(entry) {
	return `${entry.body}\n`;
}

const lines = [
	'/** Wire DTOs for the libredev control plane API. */',
	'/** GENERATED by site/scripts/gen-sdk.mjs from the repository-root openapi.json.',
	' *  Do not edit by hand: regenerate with `pnpm --dir site gen:sdk` after',
	' *  `cargo run -p xtask -- openapi --write`. The trailing "export',
	' *  compatibility map" section carries consumer names the pruned snapshot',
	' *  does not (yet) include; see the header of site/scripts/gen-sdk.mjs. */',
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

const snapshotEntries = sortedEntries(schemas);
const snapshotIds = new Set(snapshotEntries.map(([name]) => typeName(name)));
validateAliases(snapshotIds);

for (const [name, schema] of snapshotEntries) {
	lines.push(emitSchema(name, schema));
}

lines.push(
	'// --- Export compatibility map ------------------------------------------------',
	'// Consumer-facing names the pruned openapi.json snapshot does not carry:',
	'// aliases re-export a snapshot schema; shapes are pinned to the Rust',
	'// source named in each doc comment. Remove an entry once `xtask openapi',
	'// --write` emits the schema (gen-sdk.mjs then fails the build if a',
	'// consumer still needs a name nothing provides, and passes if the entry',
	'// is gone).',
	''
);
for (const entry of EXPORT_ALIASES) {
	const note = entry.note ? `/** ${oneLine(entry.note)} */\n` : '';
	lines.push(`${note}export type ${entry.name} = ${entry.target};\n`);
}
for (const entry of COMPAT_SHAPES) {
	lines.push(compatEntryText(entry));
}

const output = `${lines
	.join('\n')
	.replace(/\n{3,}/g, '\n\n')
	.trimEnd()}\n`;

const exportedNames = new Set(
	[...output.matchAll(/^export (?:interface|type) ([A-Za-z0-9_$]+)/gm)].map((m) => m[1])
);
checkConsumerImports(exportedNames);

writeFileSync(outPath, output, 'utf8');
const count = Object.keys(schemas).length;
console.log(
	`gen-sdk: wrote ${outPath} (${count} snapshot schemas + ${compatShapeNames.size} export-map names)`
);
