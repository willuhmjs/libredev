import { API_BASE, api } from './client';
import type {
	BuildParameter,
	JsonValue,
	TemplatePreset,
	TemplateVersionParameter,
} from './types.gen';

/** One `x-libredev.options` entry of a rich parameter schema. */
export interface ParameterOption {
	value: JsonValue;
	name: string;
	description: string;
	icon: string;
}

/** Everything a creation form needs about one rich parameter, parsed from
 * the `{ name, schema }` document the server delivers (JSON Schema plus the
 * `x-libredev` extension; flag lookup mirrors the server's `schema_flag`,
 * which also accepts deprecated top-level booleans). */
export interface ParameterDescriptor {
	name: string;
	title: string;
	description: string;
	type: 'string' | 'number' | 'boolean' | 'array';
	/** Schema default serialized for a `BuildParameter` value; the server
	 * strips this for sensitive parameters. */
	default: string | undefined;
	required: boolean;
	sensitive: boolean;
	mutable: boolean;
	ephemeral: boolean;
	form: string | undefined;
	icon: string;
	options: ParameterOption[];
	minimum: number | undefined;
	maximum: number | undefined;
	pattern: string | undefined;
	patternErrorMessage: string | undefined;
}

function schemaRecord(parameter: TemplateVersionParameter): Record<string, JsonValue> {
	if (
		typeof parameter.schema !== 'object' ||
		parameter.schema === null ||
		Array.isArray(parameter.schema)
	) {
		return {};
	}
	return parameter.schema as Record<string, JsonValue>;
}

function extensionOf(record: Record<string, JsonValue>): Record<string, JsonValue> | undefined {
	const extension = record['x-libredev'];
	if (typeof extension !== 'object' || extension === null || Array.isArray(extension)) {
		return undefined;
	}
	return extension as Record<string, JsonValue>;
}

function flagOf(
	record: Record<string, JsonValue>,
	extension: Record<string, JsonValue> | undefined,
	name: string,
	fallback: boolean
): boolean {
	const fromExtension = extension?.[name];
	if (typeof fromExtension === 'boolean') return fromExtension;
	const topLevel = record[name];
	if (typeof topLevel === 'boolean') return topLevel;
	return fallback;
}

function stringOf(value: JsonValue | undefined): string {
	return typeof value === 'string' ? value : '';
}

function optionListOf(value: JsonValue | undefined): ParameterOption[] {
	if (!Array.isArray(value)) return [];
	return value.flatMap((entry) => {
		if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) return [];
		const option = entry as Record<string, JsonValue>;
		return [
			{
				value: option.value ?? '',
				name: stringOf(option.name),
				description: stringOf(option.description),
				icon: stringOf(option.icon),
			},
		];
	});
}

/** Parse one delivered schema document into a renderable descriptor. */
export function describeParameter(parameter: TemplateVersionParameter): ParameterDescriptor {
	const record = schemaRecord(parameter);
	const extension = extensionOf(record);
	const rawType = record.type;
	const type: ParameterDescriptor['type'] =
		typeof rawType === 'object' &&
		rawType !== null &&
		(rawType as Record<string, JsonValue>).type === 'array'
			? 'array'
			: rawType === 'number'
				? 'number'
				: rawType === 'boolean'
					? 'boolean'
					: 'string';
	return {
		name: parameter.name,
		title: stringOf(record.title) || parameter.name,
		description: stringOf(record.description),
		type,
		default: serializeDefault(record.default),
		required: flagOf(record, extension, 'required', false),
		sensitive: flagOf(record, extension, 'sensitive', false),
		mutable: flagOf(record, extension, 'mutable', true),
		ephemeral: flagOf(record, extension, 'ephemeral', false),
		form: typeof extension?.form === 'string' ? extension.form : undefined,
		icon: stringOf(extension?.icon),
		options: optionListOf(extension?.options),
		minimum: typeof record.minimum === 'number' ? record.minimum : undefined,
		maximum: typeof record.maximum === 'number' ? record.maximum : undefined,
		pattern: typeof record.pattern === 'string' ? record.pattern : undefined,
		patternErrorMessage:
			typeof record.patternErrorMessage === 'string' ? record.patternErrorMessage : undefined,
	};
}

/** Baseline value a parameter would take without user input: the chosen
 * preset's pin, else the schema default, else empty. */
export function parameterBaseline(
	descriptor: Pick<ParameterDescriptor, 'name' | 'default'>,
	preset: Pick<TemplatePreset, 'default_values'> | null
): string {
	const pinned = preset?.default_values.find((pin) => pin.name === descriptor.name);
	return pinned?.value ?? descriptor.default ?? '';
}

/**
 * Values to submit with a preset-aware creation form: only entries the user
 * changed from the baseline (preset pin, else schema default). Unchanged
 * parameters stay omitted so the server-side preset overlay and claim scoring
 * keep their meaning — a provided parameter outside the preset's pins is a
 * mismatch there, and clearing a default submits the empty string.
 */
export function creationParameterOverrides(
	descriptors: readonly Pick<ParameterDescriptor, 'name' | 'default'>[],
	preset: Pick<TemplatePreset, 'default_values'> | null,
	values: Readonly<Record<string, string>>
): BuildParameter[] {
	const overrides: BuildParameter[] = [];
	for (const descriptor of descriptors) {
		const baseline = parameterBaseline(descriptor, preset);
		const value = values[descriptor.name];
		if (value === undefined || value === baseline) continue;
		overrides.push({ name: descriptor.name, value });
	}
	return overrides;
}

function serializeDefault(value: JsonValue | undefined): string | undefined {
	if (value === undefined) return undefined;
	return typeof value === 'string' ? value : JSON.stringify(value);
}

/** Read a JSON Schema default as the string required by BuildParameter. */
function parameterDefaultValue(parameter: TemplateVersionParameter): string | undefined {
	if (
		typeof parameter.schema !== 'object' ||
		parameter.schema === null ||
		Array.isArray(parameter.schema) ||
		!('default' in parameter.schema)
	) {
		return undefined;
	}
	return serializeDefault(parameter.schema.default);
}

/** Apply schema defaults, then preset defaults, then explicit form values. */
export function mergeBuildParameters(
	schemas: readonly TemplateVersionParameter[],
	preset: Pick<TemplatePreset, 'default_values'> | null,
	overrides: readonly BuildParameter[] = []
): BuildParameter[] {
	const values = new Map<string, string>();
	const order: string[] = [];
	const seen = new Set<string>();
	const remember = (name: string) => {
		if (!seen.has(name)) {
			seen.add(name);
			order.push(name);
		}
	};

	for (const parameter of schemas) {
		remember(parameter.name);
		const value = parameterDefaultValue(parameter);
		if (value !== undefined) values.set(parameter.name, value);
	}
	for (const parameter of preset?.default_values ?? []) {
		remember(parameter.name);
		values.set(parameter.name, parameter.value);
	}
	for (const parameter of overrides) {
		remember(parameter.name);
		values.set(parameter.name, parameter.value);
	}

	return order.flatMap((name) => {
		const value = values.get(name);
		return value === undefined ? [] : [{ name, value }];
	});
}

// ---------------------------------------------------------------------------
// Dynamic (conditional) parameter evaluation
// ---------------------------------------------------------------------------

/** One parameter after conditional defaults, visibility, and owner-dependent
 * interpolation were applied server-side. `schema` is the same document
 * shape as `TemplateVersionParameter.schema`, already evaluated: hidden
 * parameters are absent entirely, options carry only the visible subset, and
 * `default`/`title`/`description` carry the interpolated values. Sensitive
 * parameters never echo a value or a default. */
export interface EvaluatedParameter {
	name: string;
	schema: JsonValue;
	value: string;
}

/** One evaluation complaint. Errors block creation; warnings (e.g. an
 * unresolved interpolation reference in a template default) do not. */
export interface ParameterDiagnostic {
	severity: 'error' | 'warning';
	field: string;
	code: string;
	message: string;
}

export interface ParameterEvaluation {
	parameters: EvaluatedParameter[];
	diagnostics: ParameterDiagnostic[];
}

export interface EvaluationInput {
	parameters: BuildParameter[];
	/** Preceding build's durable values (update flows); empty on create. */
	previous?: BuildParameter[];
}

/**
 * One-shot evaluation via `POST /templates/{templateId}/versions/{versionId}/parameters/evaluate`.
 * Answers 200 with diagnostics for validation failures; non-200 envelopes
 * (unknown parameter names against a non-empty schema, unfinished import)
 * reject with `ApiError` exactly like the other routes.
 */
export function evaluateVersionParameters(
	templateId: string,
	versionId: string,
	input: EvaluationInput
): Promise<ParameterEvaluation> {
	return api<ParameterEvaluation>(
		`/templates/${encodeURIComponent(templateId)}/versions/${encodeURIComponent(versionId)}/parameters/evaluate`,
		{ method: 'POST', body: input }
	);
}

/** Bidirectional evaluation socket for the same version (preferred over the
 * one-shot route while a form is open: one authenticated connection, request
 * ids echoed so stale replies can be dropped). */
export function parameterEvaluationSocketUrl(templateId: string, versionId: string): string {
	const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
	return (
		`${scheme}//${window.location.host}${API_BASE}` +
		`/templates/${encodeURIComponent(templateId)}/versions/${encodeURIComponent(versionId)}/parameters/evaluate-ws`
	);
}
