import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	creationParameterOverrides,
	describeParameter,
	evaluateVersionParameters,
	mergeBuildParameters,
	parameterBaseline,
} from './parameters';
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

describe('creation-form parameter descriptors', () => {
	it('parses the JSON Schema plus x-libredev decorations', () => {
		const descriptor = describeParameter({
			name: 'size',
			schema: {
				type: 'string',
				title: 'Instance size',
				description: 'Machine class',
				default: 'm',
				pattern: '^[smxl]$',
				patternErrorMessage: 'one of s, m, x, l',
				'x-libredev': {
					sensitive: false,
					required: true,
					mutable: false,
					icon: '/size.svg',
					options: [{ value: 'm', name: 'Medium', description: '2 vCPU', icon: '' }],
				},
			},
		});
		expect(descriptor).toMatchObject({
			name: 'size',
			title: 'Instance size',
			description: 'Machine class',
			type: 'string',
			default: 'm',
			required: true,
			sensitive: false,
			mutable: false,
			ephemeral: false,
			icon: '/size.svg',
			pattern: '^[smxl]$',
			patternErrorMessage: 'one of s, m, x, l',
		});
		expect(descriptor.options).toEqual([
			{ value: 'm', name: 'Medium', description: '2 vCPU', icon: '' },
		]);
	});

	it('reads the array schema shape and deprecated top-level flags', () => {
		const descriptor = describeParameter({
			name: 'hosts',
			schema: { type: { type: 'array', items: { type: 'string' } }, sensitive: true },
		});
		expect(descriptor.type).toBe('array');
		expect(descriptor.sensitive).toBe(true);
		expect(descriptor.title).toBe('hosts');
		expect(descriptor.options).toEqual([]);
	});

	it('survives malformed schema documents with safe fallbacks', () => {
		const descriptor = describeParameter({ name: 'weird', schema: 'not-an-object' as never });
		expect(descriptor).toMatchObject({
			name: 'weird',
			title: 'weird',
			type: 'string',
			default: undefined,
			required: false,
			sensitive: false,
			mutable: true,
		});
	});
});

describe('creation-form preset baselines and overrides', () => {
	const descriptors = [
		{ name: 'region', default: 'us-east' },
		{ name: 'size', default: 'm' },
		{ name: 'token', default: undefined },
	];
	const preset = { default_values: [{ name: 'size', value: 'l' }] };

	it('prefers the preset pin, then the schema default, then empty', () => {
		expect(parameterBaseline(descriptors[1], preset)).toBe('l');
		expect(parameterBaseline(descriptors[0], preset)).toBe('us-east');
		expect(parameterBaseline(descriptors[2], null)).toBe('');
	});

	it('submits only values that differ from the baseline', () => {
		expect(
			creationParameterOverrides(descriptors, preset, {
				region: 'us-east', // unchanged default
				size: 'xl', // changed from preset pin
				token: 'secret', // typed into an empty baseline
			})
		).toEqual([
			{ name: 'size', value: 'xl' },
			{ name: 'token', value: 'secret' },
		]);
	});

	it('treats clearing a defaulted field as an explicit empty override', () => {
		expect(creationParameterOverrides(descriptors, null, { region: '' })).toEqual([
			{ name: 'region', value: '' },
		]);
	});

	it('ignores untouched parameters and switching presets re-baselines', () => {
		expect(creationParameterOverrides(descriptors, preset, {})).toEqual([]);
		// Same edited value against a preset that pins region instead.
		const other = { default_values: [{ name: 'region', value: 'eu' }] };
		expect(creationParameterOverrides(descriptors, other, { region: 'eu' })).toEqual([]);
	});
});

describe('evaluateVersionParameters', () => {
	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('POSTs the override set and returns the evaluated documents', async () => {
		const fetchMock = vi.fn(
			async () =>
				new Response(
					JSON.stringify({
						parameters: [
							{ name: 'tier', schema: { type: 'string', default: 'gpu' }, value: 'gpu' },
						],
						diagnostics: [],
					}),
					{ headers: { 'Content-Type': 'application/json' } }
				)
		);
		vi.stubGlobal('document', { cookie: 'libredev_csrf=proof' });
		vi.stubGlobal('fetch', fetchMock);
		const evaluation = await evaluateVersionParameters('tpl/1', 'ver 2', {
			parameters: [{ name: 'tier', value: 'gpu' }],
		});
		expect(evaluation.parameters[0].value).toBe('gpu');
		const [path, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
		expect(path).toBe('/api/v1/templates/tpl%2F1/versions/ver%202/parameters/evaluate');
		expect(init.method).toBe('POST');
		expect(JSON.parse(String(init.body))).toEqual({
			parameters: [{ name: 'tier', value: 'gpu' }],
		});
	});
});
