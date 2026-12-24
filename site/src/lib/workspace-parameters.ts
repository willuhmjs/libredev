/**
 * Pure helpers for the workspace build-parameters settings form.
 *
 * The build read endpoint and the template-version evaluator both use the
 * same `BuildParameter` wire shape. These helpers only adapt that shape to
 * the existing creation form; they do not introduce a second parameter DTO.
 */
import type { BuildView, CreateBuildRequest } from './api/builds';
import type { ParameterDescriptor } from './api/parameters';
import type { BuildParameter } from './api/types.gen';
import { isWorkspaceStatusActive } from './status';

/** The server-side marker used by `GET /builds/{id}/parameters`. */
export const REDACTED_BUILD_PARAMETER = '<redacted>';

type ParameterDescriptorForForm = Pick<
	ParameterDescriptor,
	'name' | 'default' | 'required' | 'sensitive'
>;

/** Select the latest build by build number, independently of list ordering. */
export function latestWorkspaceBuild<T extends Pick<BuildView, 'build_number'>>(
	builds: readonly T[] | null | undefined
): T | null {
	let latest: T | null = null;
	for (const build of builds ?? []) {
		if (!latest || build.build_number > latest.build_number) latest = build;
	}
	return latest;
}

/**
 * Values which are safe to put in the editable form and in evaluation
 * `previous`. Sensitive rows are never copied, even if an older server
 * accidentally returns a value instead of the redaction marker. Unknown and
 * redacted rows are omitted as well: they are not editable schema fields.
 */
export function readableBuildParameterValues(
	parameters: readonly BuildParameter[],
	descriptors: readonly Pick<ParameterDescriptor, 'name' | 'sensitive'>[]
): Record<string, string> {
	const declared = new Set(descriptors.map((descriptor) => descriptor.name));
	const sensitive = new Set(
		descriptors.filter((descriptor) => descriptor.sensitive).map((descriptor) => descriptor.name)
	);
	const values: Record<string, string> = {};
	for (const parameter of parameters) {
		if (
			!declared.has(parameter.name) ||
			sensitive.has(parameter.name) ||
			parameter.value === REDACTED_BUILD_PARAMETER
		) {
			continue;
		}
		values[parameter.name] = parameter.value;
	}
	return values;
}

/** Previous values for dynamic evaluation. Redacted secrets stay on the server. */
export function evaluationPreviousParameters(
	parameters: readonly BuildParameter[],
	descriptors: readonly Pick<ParameterDescriptor, 'name' | 'sensitive'>[]
): BuildParameter[] {
	return Object.entries(readableBuildParameterValues(parameters, descriptors)).map(
		([name, value]) => ({ name, value })
	);
}

function currentParameterMap(parameters: readonly BuildParameter[]): Map<string, string> {
	return new Map(parameters.map((parameter) => [parameter.name, parameter.value]));
}

/**
 * Client-side required checks mirror the evaluator's empty-string rule. An
 * existing sensitive row is treated as an inherited secret without reading
 * its value; editing it to an empty string is still a required mismatch.
 * The enqueue remains authoritative for the actual secret's contents.
 */
export function requiredBuildParameterErrors(
	descriptors: readonly ParameterDescriptorForForm[],
	parameters: readonly BuildParameter[],
	values: Readonly<Record<string, string>>
): Record<string, string> {
	const current = currentParameterMap(parameters);
	const errors: Record<string, string> = {};
	for (const descriptor of descriptors) {
		if (!descriptor.required) continue;
		const edited = values[descriptor.name];
		let present: boolean;
		if (edited !== undefined) {
			present = edited !== '';
		} else if (descriptor.sensitive) {
			present = current.has(descriptor.name);
		} else {
			const stored = current.get(descriptor.name);
			const value = stored === REDACTED_BUILD_PARAMETER ? '' : (stored ?? descriptor.default ?? '');
			present = value !== '';
		}
		if (!present) errors[descriptor.name] = 'is required';
	}
	return errors;
}

/**
 * Remove evaluation complaints which can only be produced by the unknown
 * contents of an unchanged redacted secret. The form still validates any new
 * sensitive input, and the server validates the inherited secret on enqueue.
 */
export function buildParameterErrors(
	descriptors: readonly ParameterDescriptorForForm[],
	parameters: readonly BuildParameter[],
	values: Readonly<Record<string, string>>,
	evaluationErrors: Readonly<Record<string, string>> = {}
): Record<string, string> {
	const current = currentParameterMap(parameters);
	const errors: Record<string, string> = { ...evaluationErrors };
	for (const descriptor of descriptors) {
		if (
			descriptor.sensitive &&
			current.has(descriptor.name) &&
			values[descriptor.name] === undefined
		) {
			delete errors[descriptor.name];
		}
	}
	return { ...errors, ...requiredBuildParameterErrors(descriptors, parameters, values) };
}

/**
 * Submit only differences from the latest build. Sensitive rows are omitted
 * until the user actually edits them, so `<redacted>` can never become an
 * override. Clearing an edited non-sensitive value is an explicit override.
 */
export function buildParameterOverrides(
	descriptors: readonly ParameterDescriptorForForm[],
	parameters: readonly BuildParameter[],
	values: Readonly<Record<string, string>>
): BuildParameter[] {
	const current = currentParameterMap(parameters);
	const readable = readableBuildParameterValues(parameters, descriptors);
	const overrides: BuildParameter[] = [];
	for (const descriptor of descriptors) {
		const edited = values[descriptor.name];
		if (descriptor.sensitive) {
			if (edited !== undefined) overrides.push({ name: descriptor.name, value: edited });
			continue;
		}
		const stored = current.get(descriptor.name);
		const baseline =
			stored === REDACTED_BUILD_PARAMETER
				? ''
				: (readable[descriptor.name] ?? descriptor.default ?? '');
		const value = edited ?? baseline;
		if (value !== baseline) overrides.push({ name: descriptor.name, value });
	}
	return overrides;
}

/** A start is also the restart operation; pin the version whose values were read. */
export function buildStartRequest(
	build: Pick<BuildView, 'template_version_id'>,
	overrides: readonly BuildParameter[]
): CreateBuildRequest {
	return {
		transition: 'start',
		template_version_id: build.template_version_id,
		rich_parameter_values: overrides.map((parameter) => ({ ...parameter })),
	};
}

/** Match the workspace page's start guard, including the deleted state. */
export function canStartWorkspace(status: string): boolean {
	return !isWorkspaceStatusActive(status) && status !== 'running' && status !== 'deleted';
}
