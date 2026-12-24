/**
 * Pure state helpers for the template builder wizard
 * (`/templates/new/builder`). The wizard's steps — choose a base, add
 * compatible modules, edit variables, preview the composed files, publish —
 * are plain data transformations so the flow is testable without SvelteKit.
 * The compatibility and variable rules mirror the server's compose gate
 * (`templates/builder.rs`); the server stays authoritative, these checks
 * only pin errors to the right form control before a request round-trips.
 */

import type {
	BuilderBase,
	BuilderModule,
	BuilderVariable,
	ComposeInput,
	ComposeModuleInput,
} from './api/template-builder';

export type VariableValue = string | number | boolean;

/** Edit values keyed by declaring source (base or module id), then name. */
export type VariableValues = Record<string, Record<string, VariableValue>>;

/** Wizard step ids in navigation order. */
export const WIZARD_STEPS = ['base', 'modules', 'variables', 'preview', 'publish'] as const;
export type WizardStep = (typeof WIZARD_STEPS)[number];

/**
 * Mirror of the server's `?base=` filter: OS-compatible, base-compatible
 * (an empty `compatible_bases` means any base), and not already shipped by
 * the base. Keeps the wizard honest when it filters the unfiltered catalog.
 */
export function compatibleModulesFor(
	base: BuilderBase | null | undefined,
	modules: BuilderModule[] | undefined
): BuilderModule[] {
	if (!base || !modules) return [];
	return modules.filter(
		(module) =>
			module.compatible_os.includes(base.os) &&
			(module.compatible_bases.length === 0 || module.compatible_bases.includes(base.id)) &&
			!base.included_modules.includes(module.id)
	);
}

/** Add one module to the selection, pulling in its `requires` closure. */
export function addModule(
	modules: BuilderModule[],
	selected: readonly string[],
	id: string
): string[] {
	if (selected.includes(id)) {
		return modules.filter((module) => selected.includes(module.id)).map((module) => module.id);
	}
	const byId = new Map(modules.map((module) => [module.id, module]));
	const next = new Set(selected);
	const queue = [id];
	while (queue.length > 0) {
		const current = queue.shift() as string;
		if (next.has(current)) continue;
		next.add(current);
		for (const required of byId.get(current)?.requires ?? []) {
			if (!next.has(required)) queue.push(required);
		}
	}
	return modules.filter((module) => next.has(module.id)).map((module) => module.id);
}

/**
 * Remove one module from the selection, also removing every module whose
 * `requires` closure no longer holds, so the selection stays composable.
 */
export function removeModule(
	modules: BuilderModule[],
	selected: readonly string[],
	id: string
): string[] {
	let next = selected.filter((entry) => entry !== id);
	const byId = new Map(modules.map((module) => [module.id, module]));
	for (;;) {
		const dropped = next.find((entry) =>
			(byId.get(entry)?.requires ?? []).some((required) => !next.includes(required))
		);
		if (!dropped) break;
		next = next.filter((entry) => entry !== dropped);
	}
	return modules.filter((module) => next.includes(module.id)).map((module) => module.id);
}

/** Selected modules that `id` cannot coexist with, by catalog order. */
export function conflictsFor(
	modules: BuilderModule[],
	selected: readonly string[],
	id: string
): string[] {
	const definition = modules.find((module) => module.id === id);
	if (!definition) return [];
	return modules
		.filter(
			(module) =>
				selected.includes(module.id) &&
				(definition.conflicts.includes(module.id) || module.conflicts.includes(definition.id))
		)
		.map((module) => module.id);
}

/**
 * Every variable the selection exposes: base variables first, then each
 * selected module's in catalog order — the same order the server renders.
 */
export function variablesForSelection(
	base: BuilderBase | null | undefined,
	selectedModules: readonly BuilderModule[]
): BuilderVariable[] {
	if (!base) return [];
	return [...base.variables, ...selectedModules.flatMap((module) => module.variables)];
}

/**
 * Seed the edit map from the catalog defaults: required variables without a
 * default start as an empty string (numbers as ''), everything else carries
 * its shipped default so publishing without edits reproduces the base.
 */
export function initialValues(variables: readonly BuilderVariable[]): VariableValues {
	const out: VariableValues = {};
	for (const variable of variables) {
		out[variable.source] ??= {};
		if (variable.type === 'bool') {
			out[variable.source][variable.name] = Boolean(variable.default ?? false);
		} else if (variable.type === 'number') {
			out[variable.source][variable.name] =
				variable.default === undefined || variable.default === null ? '' : String(variable.default);
		} else {
			out[variable.source][variable.name] = String(variable.default ?? '');
		}
	}
	return out;
}

/** Coerce one raw edit value to the declared type or explain why it fails. */
export function coerceValue(
	variable: BuilderVariable,
	value: VariableValue | undefined
): { ok: true; value: VariableValue } | { ok: false; message: string } {
	if (variable.type === 'number') {
		if (typeof value === 'number') return { ok: true, value };
		const text = String(value ?? '').trim();
		const parsed = Number(text);
		if (text === '' || !Number.isFinite(parsed)) {
			return { ok: false, message: `Enter a number for ${label(variable)}.` };
		}
		return { ok: true, value: parsed };
	}
	if (variable.type === 'bool') {
		if (typeof value === 'boolean') return { ok: true, value };
		if (value === 'true') return { ok: true, value: true };
		if (value === 'false') return { ok: true, value: false };
		return { ok: false, message: `${label(variable)} must be a checkbox value.` };
	}
	if (typeof value === 'string') return { ok: true, value };
	return { ok: false, message: `${label(variable)} must be text.` };
}

/** Display label for one variable (display name falling back to the id). */
export function label(variable: BuilderVariable): string {
	return variable.display_name || variable.name;
}

/**
 * Validate one edit against the variable's declared metadata, mirroring the
 * server's compose gate: presence, type, enum membership, numeric bounds,
 * and the validation regex. Returns the message to show, or null.
 */
export function validateVariableValue(
	variable: BuilderVariable,
	value: VariableValue | undefined
): string | null {
	const empty =
		value === undefined || value === null || (typeof value === 'string' && value.trim() === '');
	if (empty) {
		return variable.required ? `${label(variable)} is required.` : null;
	}
	const coerced = coerceValue(variable, value);
	if (!coerced.ok) return coerced.message;
	const actual = coerced.value;
	if (variable.options && variable.options.length > 0) {
		const match = variable.options.some((option) => option.value === actual);
		if (!match) {
			const known = variable.options.map((option) => option.name || String(option.value));
			return `${label(variable)} must be one of ${known.join(', ')}.`;
		}
	}
	if (typeof actual === 'number') {
		if (variable.minimum !== undefined && actual < variable.minimum) {
			return `${label(variable)} must be at least ${variable.minimum}.`;
		}
		if (variable.maximum !== undefined && actual > variable.maximum) {
			return `${label(variable)} must be at most ${variable.maximum}.`;
		}
	}
	if (typeof actual === 'string' && variable.regex) {
		let pattern: RegExp | null = null;
		try {
			pattern = new RegExp(variable.regex);
		} catch {
			pattern = null;
		}
		if (pattern && !pattern.test(actual)) {
			return variable.error
				? `${label(variable)}: ${variable.error}`
				: `${label(variable)} does not match the required pattern.`;
		}
	}
	return null;
}

/**
 * Validate every visible variable. Keys are `${source}.${name}` so the page
 * can pin each message to its input; empty values for optional variables
 * pass and are omitted from the compose request.
 */
export function validateVariables(
	variables: readonly BuilderVariable[],
	values: VariableValues
): Record<string, string> {
	const errors: Record<string, string> = {};
	for (const variable of variables) {
		const message = validateVariableValue(variable, values[variable.source]?.[variable.name]);
		if (message) errors[`${variable.source}.${variable.name}`] = message;
	}
	return errors;
}

/**
 * Build the compose request from the edit map. Optional number fields left
 * blank are omitted so the shipped default survives; everything else is
 * coerced and sent explicitly, matching what the preview validated.
 */
export function buildComposeRequest(
	base: BuilderBase,
	selectedModules: readonly BuilderModule[],
	values: VariableValues
): ComposeInput {
	const variables = variablesForSelection(base, selectedModules);
	const baseVariables: Record<string, VariableValue> = {};
	const moduleInputs = new Map<string, ComposeModuleInput>();
	for (const module of selectedModules) {
		moduleInputs.set(module.id, { id: module.id, variables: {} });
	}
	for (const variable of variables) {
		const raw = values[variable.source]?.[variable.name];
		const omitted = variable.type === 'number' && typeof raw === 'string' && raw.trim() === '';
		if (omitted) continue;
		const coerced = coerceValue(variable, raw);
		if (!coerced.ok) continue; // the page gates on validateVariables first
		const target =
			variable.source === base.id
				? baseVariables
				: (moduleInputs.get(variable.source)?.variables as Record<string, VariableValue>);
		if (target) target[variable.name] = coerced.value;
	}
	return {
		base_id: base.id,
		base_variables: baseVariables,
		modules: [...moduleInputs.values()],
	};
}
