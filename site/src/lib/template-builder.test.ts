import { describe, expect, it } from 'vitest';
import {
	addModule,
	buildComposeRequest,
	compatibleModulesFor,
	conflictsFor,
	initialValues,
	removeModule,
	validateVariables,
	validateVariableValue,
	variablesForSelection,
	WIZARD_STEPS,
} from './template-builder';
import type { BuilderBase, BuilderModule, BuilderVariable } from './api/template-builder';

function base(overrides: Partial<BuilderBase> = {}): BuilderBase {
	return {
		id: 'docker-local',
		name: 'Docker (local)',
		description: 'A local Docker container workspace.',
		icon: '/icon/docker.svg',
		os: 'linux',
		provisioner: 'terraform',
		starter_id: 'docker-local',
		prerequisites: [],
		agents: [{ name: 'main', os: 'linux', description: 'The workspace agent.' }],
		included_modules: ['code-server'],
		variables: [
			{
				name: 'image',
				display_name: 'Container image',
				description: 'Image used for the container.',
				type: 'string',
				default: 'libredev/workspace:latest',
				required: false,
				sensitive: false,
				regex: '^.+$',
				error: 'Choose a container image.',
				source: 'docker-local',
			},
			{
				name: 'cpus',
				description: 'Number of CPUs.',
				type: 'number',
				default: 2,
				required: false,
				sensitive: false,
				minimum: 1,
				maximum: 8,
				source: 'docker-local',
			},
		],
		...overrides,
	};
}

function module(id: string, overrides: Partial<BuilderModule> = {}): BuilderModule {
	return {
		id,
		name: id,
		description: '',
		icon: '',
		category: 'general',
		version: '1.0.0',
		compatible_os: ['linux'],
		compatible_bases: [],
		requires: [],
		conflicts: [],
		included_by: [],
		attaches_to_agent: false,
		variables: [],
		...overrides,
	};
}

function variable(overrides: Partial<BuilderVariable> = {}): BuilderVariable {
	return {
		name: 'value',
		description: '',
		type: 'string',
		required: false,
		sensitive: false,
		source: 'docker-local',
		...overrides,
	};
}

describe('wizard steps', () => {
	it('walks base → modules → variables → preview → publish', () => {
		expect(WIZARD_STEPS).toEqual(['base', 'modules', 'variables', 'preview', 'publish']);
	});
});

describe('compatibleModulesFor', () => {
	const modules = [
		module('persistent-home-volume', { compatible_bases: ['docker-local'] }),
		module('git-config'),
		module('windows-only', { compatible_os: ['windows'] }),
		module('other-base-only', { compatible_bases: ['other'] }),
		module('code-server'),
	];

	it('mirrors the server filter: OS, base support, and shipped modules', () => {
		expect(compatibleModulesFor(base(), modules).map((entry) => entry.id)).toEqual([
			'persistent-home-volume',
			'git-config',
		]);
	});

	it('returns nothing without a base or catalog', () => {
		expect(compatibleModulesFor(null, modules)).toEqual([]);
		expect(compatibleModulesFor(base(), undefined)).toEqual([]);
	});
});

describe('selection closure', () => {
	const modules = [
		module('persistent-home-volume'),
		module('dotfiles', { requires: ['persistent-home-volume'] }),
		module('git-config', { conflicts: ['git-config-alt'] }),
		module('git-config-alt', { conflicts: ['git-config'] }),
	];

	it('pulls the requires closure into the selection, in catalog order', () => {
		expect(addModule(modules, [], 'dotfiles')).toEqual(['persistent-home-volume', 'dotfiles']);
		expect(addModule(modules, ['git-config'], 'dotfiles')).toEqual([
			'persistent-home-volume',
			'dotfiles',
			'git-config',
		]);
		// Adding an already-selected module is a no-op copy.
		expect(addModule(modules, ['dotfiles', 'persistent-home-volume'], 'dotfiles')).toEqual([
			'persistent-home-volume',
			'dotfiles',
		]);
	});

	it('drops dependents whose requirements no longer hold', () => {
		expect(
			removeModule(modules, ['persistent-home-volume', 'dotfiles'], 'persistent-home-volume')
		).toEqual([]);
		expect(removeModule(modules, ['persistent-home-volume', 'dotfiles'], 'dotfiles')).toEqual([
			'persistent-home-volume',
		]);
	});

	it('reports selected conflicts in both directions', () => {
		expect(conflictsFor(modules, ['git-config'], 'git-config-alt')).toEqual(['git-config']);
		expect(conflictsFor(modules, [], 'git-config-alt')).toEqual([]);
	});
});

describe('variable defaults and validation', () => {
	it('seeds edit values from catalog defaults', () => {
		const seeded = initialValues(variablesForSelection(base(), []));
		expect(seeded['docker-local']).toEqual({ image: 'libredev/workspace:latest', cpus: '2' });
	});

	it('requires required variables and applies declared bounds and patterns', () => {
		expect(validateVariableValue(variable({ required: true, name: 'repo' }), '')).toBe(
			'repo is required.'
		);
		expect(validateVariableValue(variable(), '')).toBeNull();
		expect(
			validateVariableValue(variable({ name: 'image', regex: '^.+$', error: 'Choose one.' }), '')
		).toBeNull(); // optional, left blank
		expect(
			validateVariableValue(variable({ type: 'number', minimum: 1, maximum: 8, name: 'cpus' }), '9')
		).toBe('cpus must be at most 8.');
		expect(validateVariableValue(variable({ type: 'number', minimum: 1, name: 'cpus' }), '0')).toBe(
			'cpus must be at least 1.'
		);
		expect(validateVariableValue(variable({ type: 'number', name: 'cpus' }), 'two')).toBe(
			'Enter a number for cpus.'
		);
		expect(
			validateVariableValue(variable({ type: 'number', name: 'cpus', default: 2 }), '4')
		).toBeNull();
	});

	it('honours display names, enum options, and validation errors', () => {
		const tagged = variable({
			name: 'environment_tag',
			display_name: 'Environment tag',
			options: [
				{ name: 'Development', value: 'dev' },
				{ name: 'Production', value: 'prod' },
			],
		});
		expect(validateVariableValue(tagged, 'qa')).toBe(
			'Environment tag must be one of Development, Production.'
		);
		expect(validateVariableValue(tagged, 'prod')).toBeNull();
		const patterned = variable({ name: 'path', regex: '^/.*$', error: 'Use an absolute path.' });
		expect(validateVariableValue(patterned, 'tmp')).toBe('path: Use an absolute path.');
	});

	it('collects keyed errors for the whole form', () => {
		const variables = [
			variable({ name: 'image', regex: '^.+$', error: 'Choose one.' }),
			variable({ name: 'replicas', type: 'number', required: true, source: 'm' }),
		];
		const errors = validateVariables(variables, {
			'docker-local': { image: '' },
			m: { replicas: 'x' },
		});
		expect(errors['m.replicas']).toBe('Enter a number for replicas.');
		expect(errors['docker-local.image']).toBeUndefined();
	});
});

describe('buildComposeRequest', () => {
	it('coerces typed values, groups them per source, and omits blank optionals', () => {
		const home = module('persistent-home-volume', {
			variables: [
				{
					name: 'home_mount_path',
					description: '',
					type: 'string',
					default: '/home/coder',
					required: false,
					sensitive: false,
					source: 'persistent-home-volume',
				},
			],
		});
		const tag = module('workspace-tag', {
			variables: [variable({ name: 'environment_tag', default: 'dev', source: 'workspace-tag' })],
		});
		const selected = [home, tag];
		const values = initialValues(variablesForSelection(base(), selected));
		values['docker-local'].cpus = '4';
		values['workspace-tag'].environment_tag = 'staging';
		// A blank optional number is omitted so the shipped default survives.
		values['docker-local'].image = 'alpine:3.20';

		const request = buildComposeRequest(base(), selected, values);
		expect(request).toEqual({
			base_id: 'docker-local',
			base_variables: { image: 'alpine:3.20', cpus: 4 },
			modules: [
				{ id: 'persistent-home-volume', variables: { home_mount_path: '/home/coder' } },
				{ id: 'workspace-tag', variables: { environment_tag: 'staging' } },
			],
		});
	});

	it('keeps an explicit blank string for optional string variables', () => {
		const git = module('git-config', {
			variables: [variable({ name: 'git_user_name', default: '', source: 'git-config' })],
		});
		const values = initialValues(variablesForSelection(base(), [git]));
		const request = buildComposeRequest(base(), [git], values);
		expect(request.modules?.[0]?.variables).toEqual({ git_user_name: '' });
	});
});
