/**
 * Template builder API. Field-for-field against the delivered server module
 * `crates/libredev-server/src/templates/builder.rs`, mounted at:
 *
 *   GET  /templates/builder/bases               ({ bases: BuilderBase[], total })
 *   GET  /templates/builder/modules[?base=id]   ({ modules: BuilderModule[], total })
 *   POST /templates/builder/compose             (ComposeResponse)
 *
 * All three routes answer the existence-hiding 404 envelope while the
 * deployment disables the builder (`template_builder_enabled`), so a 404 on
 * the catalog GETs is the wizard's "feature is off" signal. Compose requires
 * the `template:manage` scope; publishing then continues through the ordinary
 * upload/import path in `./templates` (upload the composed archive, create
 * the version, wait, activate) — nothing here bypasses archive validation.
 */

import { api } from './client';

/** One `option` choice declared by a parameter block. */
export interface BuilderVariableOption {
	name: string;
	value: string | number | boolean | null;
	description?: string;
}

/** One user-settable variable parsed from a base or module snippet. */
export interface BuilderVariable {
	name: string;
	display_name?: string;
	description: string;
	type: 'string' | 'number' | 'bool';
	default?: string | number | boolean | null;
	required: boolean;
	sensitive: boolean;
	options?: BuilderVariableOption[];
	minimum?: number;
	maximum?: number;
	regex?: string;
	error?: string;
	/** Catalog entry (base id or module id) declaring this variable. */
	source: string;
}

export interface BuilderPrerequisite {
	id: string;
	name: string;
	description: string;
}

export interface BuilderBaseAgent {
	name: string;
	os: string;
	description: string;
}

/** One builder base with its compatibility metadata and variables. */
export interface BuilderBase {
	id: string;
	name: string;
	description: string;
	icon: string;
	os: string;
	provisioner: string;
	/** Starter id this base is the builder variant of, for cross-links. */
	starter_id: string;
	prerequisites: BuilderPrerequisite[];
	agents: BuilderBaseAgent[];
	/** Module ids the base already ships; the wizard never offers them. */
	included_modules: string[];
	variables: BuilderVariable[];
}

/** One builder module with its compatibility metadata and variables. */
export interface BuilderModule {
	id: string;
	name: string;
	description: string;
	icon: string;
	category: string;
	version: string;
	compatible_os: string[];
	compatible_bases: string[];
	requires: string[];
	conflicts: string[];
	included_by: string[];
	attaches_to_agent: boolean;
	variables: BuilderVariable[];
}

export interface BaseListBody {
	bases: BuilderBase[];
	total: number;
}

export interface ModuleListBody {
	modules: BuilderModule[];
	total: number;
}

/** One selected module in a compose request. */
export interface ComposeModuleInput {
	id: string;
	agent_name?: string;
	variables?: Record<string, string | number | boolean>;
}

/** `POST /templates/builder/compose` body. */
export interface ComposeInput {
	base_id: string;
	base_variables?: Record<string, string | number | boolean>;
	modules?: ComposeModuleInput[];
}

export interface ComposeFile {
	path: string;
	content: string;
}

/** `POST /templates/builder/compose` reply. */
export interface ComposeResponse {
	base_id: string;
	module_ids: string[];
	files: ComposeFile[];
	readme: string;
	/** sha256 hex of the base64 `archive` bytes. */
	hash: string;
	/** base64 standard encoding of the validated tar archive. */
	archive: string;
	warnings: string[];
}

/** `GET /templates/builder/bases`. */
export function listBuilderBases(): Promise<BaseListBody> {
	return api<BaseListBody>('/templates/builder/bases');
}

/**
 * `GET /templates/builder/modules`. With `baseId` the server filters by the
 * compatibility metadata and drops base-included modules; an unknown base id
 * is a 400 on the `base` field.
 */
export function listBuilderModules(baseId?: string): Promise<ModuleListBody> {
	const qs = baseId ? `?base=${encodeURIComponent(baseId)}` : '';
	return api<ModuleListBody>(`/templates/builder/modules${qs}`);
}

/** `POST /templates/builder/compose`: validate, render, and preview. */
export function composeTemplate(input: ComposeInput): Promise<ComposeResponse> {
	return api<ComposeResponse>('/templates/builder/compose', { method: 'POST', body: input });
}

/** Decode a compose reply's base64 archive into uploadable tar bytes. */
export function decodeComposeArchive(compose: ComposeResponse): Uint8Array<ArrayBuffer> {
	const binary = atob(compose.archive);
	const bytes = new Uint8Array(new ArrayBuffer(binary.length));
	for (let index = 0; index < binary.length; index += 1) {
		bytes[index] = binary.charCodeAt(index);
	}
	return bytes;
}
