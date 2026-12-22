import type {
	BuildParameter,
	JsonValue,
	TemplatePreset,
	TemplateVersionParameter,
} from './types.gen';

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
