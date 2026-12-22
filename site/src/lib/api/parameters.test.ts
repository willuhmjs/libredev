import { describe, expect, it } from 'vitest';
import { mergeBuildParameters } from './parameters';
import type { TemplateVersionParameter } from './types.gen';

const schemas: TemplateVersionParameter[] = [
	{ name: 'region', schema: { type: 'string', default: 'us-east' } },
	{ name: 'count', schema: { type: 'number', default: 2 } },
	{ name: 'enabled', schema: { type: 'boolean' } },
];

describe('workspace build parameters', () => {
	it('layers schema defaults, preset values, and explicit overrides in that order', () => {
		const result = mergeBuildParameters(
			schemas,
			{
				default_values: [
					{ name: 'region', value: 'eu-west' },
					{ name: 'preset_only', value: 'included' },
				],
			},
			[
				{ name: 'count', value: '4' },
				{ name: 'enabled', value: 'false' },
			]
		);

		expect(result).toEqual([
			{ name: 'region', value: 'eu-west' },
			{ name: 'count', value: '4' },
			{ name: 'enabled', value: 'false' },
			{ name: 'preset_only', value: 'included' },
		]);
	});

	it('serializes JSON Schema defaults to contract string values', () => {
		const result = mergeBuildParameters(
			[
				...schemas,
				{ name: 'flags', schema: { type: 'array', default: ['a', 'b'] } },
				{ name: 'disabled', schema: { type: 'boolean', default: false } },
			],
			null
		);

		expect(result).toEqual([
			{ name: 'region', value: 'us-east' },
			{ name: 'count', value: '2' },
			{ name: 'flags', value: '["a","b"]' },
			{ name: 'disabled', value: 'false' },
		]);
	});
});
