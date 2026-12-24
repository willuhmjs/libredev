import { describe, expect, it } from 'vitest';
import { describeParameter } from './api/parameters';
import {
	buildParameterErrors,
	buildParameterOverrides,
	buildStartRequest,
	canStartWorkspace,
	evaluationPreviousParameters,
	latestWorkspaceBuild,
	readableBuildParameterValues,
	REDACTED_BUILD_PARAMETER,
	requiredBuildParameterErrors,
} from './workspace-parameters';

const region = describeParameter({
	name: 'region',
	schema: { type: 'string', default: 'us-east', 'x-libredev': { required: true } },
});
const token = describeParameter({
	name: 'token',
	schema: { type: 'string', 'x-libredev': { sensitive: true, required: true } },
});
const count = describeParameter({
	name: 'count',
	schema: { type: 'number', default: 2 },
});
const descriptors = [region, token, count];

describe('latest workspace build selection', () => {
	it('chooses the greatest build number even when the response is not sorted', () => {
		const builds = [
			{ id: 'b7', build_number: 7 },
			{ id: 'b12', build_number: 12 },
			{ id: 'b9', build_number: 9 },
		];
		expect(latestWorkspaceBuild(builds)?.id).toBe('b12');
	});

	it('returns null for an empty or unavailable build list', () => {
		expect(latestWorkspaceBuild([])).toBeNull();
		expect(latestWorkspaceBuild(undefined)).toBeNull();
	});
});

describe('redacted build values', () => {
	it('never copies sensitive or redacted values into editable state', () => {
		const values = readableBuildParameterValues(
			[
				{ name: 'region', value: 'eu-west' },
				{ name: 'token', value: REDACTED_BUILD_PARAMETER },
				{ name: 'count', value: REDACTED_BUILD_PARAMETER },
				{ name: 'removed', value: 'not-in-this-version' },
			],
			descriptors
		);
		expect(values).toEqual({ region: 'eu-west' });
		expect(JSON.stringify(values)).not.toContain(REDACTED_BUILD_PARAMETER);
	});

	it('keeps redacted secrets out of evaluation previous values', () => {
		expect(
			evaluationPreviousParameters(
				[
					{ name: 'region', value: 'eu-west' },
					{ name: 'token', value: REDACTED_BUILD_PARAMETER },
				],
				descriptors
			)
		).toEqual([{ name: 'region', value: 'eu-west' }]);
	});

	it('suppresses unverifiable complaints for an unchanged inherited secret', () => {
		const parameters = [{ name: 'token', value: REDACTED_BUILD_PARAMETER }];
		expect(buildParameterErrors(descriptors, parameters, {}, { token: 'is required' })).toEqual({});
	});
});

describe('required mismatch repair', () => {
	it('reports an empty required value and clears the error after repair', () => {
		const parameters = [{ name: 'region', value: '' }];
		expect(requiredBuildParameterErrors([region], parameters, {})).toEqual({
			region: 'is required',
		});
		expect(requiredBuildParameterErrors([region], parameters, { region: 'eu-west' })).toEqual({});
	});

	it('allows an inherited redacted required secret but validates an explicit clear', () => {
		const parameters = [{ name: 'token', value: REDACTED_BUILD_PARAMETER }];
		expect(requiredBuildParameterErrors([token], parameters, {})).toEqual({});
		expect(requiredBuildParameterErrors([token], parameters, { token: '' })).toEqual({
			token: 'is required',
		});
		expect(requiredBuildParameterErrors([token], parameters, { token: 'new-secret' })).toEqual({});
	});
});

describe('build override requests', () => {
	it('submits only changed readable values and never submits redaction markers', () => {
		const parameters = [
			{ name: 'region', value: 'us-east' },
			{ name: 'token', value: REDACTED_BUILD_PARAMETER },
			{ name: 'count', value: '2' },
		];
		expect(
			buildParameterOverrides(descriptors, parameters, {
				region: 'us-east',
				count: '4',
			})
		).toEqual([{ name: 'count', value: '4' }]);
	});

	it('includes explicit clears and newly entered sensitive values', () => {
		const parameters = [
			{ name: 'region', value: 'us-east' },
			{ name: 'token', value: REDACTED_BUILD_PARAMETER },
		];
		expect(
			buildParameterOverrides(descriptors, parameters, { region: '', token: 'new-secret' })
		).toEqual([
			{ name: 'region', value: '' },
			{ name: 'token', value: 'new-secret' },
		]);
	});

	it('starts or restarts on the existing start path with the read version pinned', () => {
		const request = buildStartRequest({ template_version_id: 'version-7' }, [
			{ name: 'region', value: 'eu-west' },
		]);
		expect(request).toEqual({
			transition: 'start',
			template_version_id: 'version-7',
			rich_parameter_values: [{ name: 'region', value: 'eu-west' }],
		});
	});

	it('allows settled starts but guards active, running, and deleted workspaces', () => {
		expect(canStartWorkspace('stopped')).toBe(true);
		expect(canStartWorkspace('failed')).toBe(true);
		expect(canStartWorkspace('running')).toBe(false);
		expect(canStartWorkspace('starting')).toBe(false);
		expect(canStartWorkspace('deleting')).toBe(false);
		expect(canStartWorkspace('deleted')).toBe(false);
	});
});
