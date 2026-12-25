import { afterEach, describe, expect, it, vi } from 'vitest';
import { describeParameter } from '$lib/api/parameters';
import { templateKeys } from '$lib/api/queries/templates';
import { createParameterEvaluator } from '$lib/parameter-evaluation';
import {
	buildEmbedButtonUrl,
	buildEmbedMarkdown,
	copyEmbedMarkdown,
	embedParameterValues,
	testEmbedButtonUrl,
	type EmbedButtonUrlOptions,
} from './embed';

function descriptor(name: string, extra: Record<string, unknown> = {}) {
	return describeParameter({ name, schema: { type: 'string', ...extra } });
}

function options(extra: Partial<EmbedButtonUrlOptions> = {}): EmbedButtonUrlOptions {
	return {
		origin: 'https://libredev.example',
		workspacePath: '/templates/team/new-workspace',
		organizationId: 'org-a',
		templateId: 'tpl-a',
		mode: 'manual',
		descriptors: [descriptor('region', { default: 'us-east-1' })],
		values: { region: 'eu-west-1' },
		...extra,
	};
}

afterEach(() => {
	vi.useRealTimers();
	vi.restoreAllMocks();
});

describe('embed button URLs', () => {
	it('preserves organization and template identity and serializes parameter values', () => {
		const url = new URL(buildEmbedButtonUrl(options({ mode: 'auto' })));
		expect(url.origin).toBe('https://libredev.example');
		expect(url.pathname).toBe('/templates/team/new-workspace');
		expect(url.searchParams.get('organization')).toBe('org-a');
		expect(url.searchParams.get('template')).toBe('tpl-a');
		expect(url.searchParams.get('mode')).toBe('auto');
		expect(url.searchParams.get('param.region')).toBe('eu-west-1');
	});

	it('uses the resolved row identity when the organization switches', () => {
		const first = new URL(buildEmbedButtonUrl(options()));
		const second = new URL(
			buildEmbedButtonUrl(
				options({ organizationId: 'org-b', templateId: 'tpl-b', mode: 'auto' })
			)
		);
		expect(first.searchParams.get('organization')).toBe('org-a');
		expect(first.searchParams.get('template')).toBe('tpl-a');
		expect(second.searchParams.get('organization')).toBe('org-b');
		expect(second.searchParams.get('template')).toBe('tpl-b');
		expect(first.toString()).not.toBe(second.toString());
		// The gate-76 lookup cache has the same isolation boundary: a name in
		// two organizations must never share a by-name entry.
		expect(templateKeys.byName('team', 'org-a')).not.toEqual(
			templateKeys.byName('team', 'org-b')
		);
	});

	it('retains an explicitly cleared non-sensitive default', () => {
		const values = embedParameterValues(
			[descriptor('region', { default: 'us-east-1' })],
			{ region: '' }
		);
		expect(values).toEqual({ region: '' });
	});

	it('never lets a destination query or another origin add ambient credentials', () => {
		expect(() =>
			buildEmbedButtonUrl(
				options({ workspacePath: 'https://other.example/templates/team/new-workspace' })
			)
		).toThrow('must use the LibreDev origin');
		const url = new URL(
			buildEmbedButtonUrl(
				options({
					origin: 'https://user:pass@libredev.example/path?token=ambient',
					workspacePath: '/templates/team/new-workspace?token=also-ambient',
				})
			)
		);
		expect(url.username).toBe('');
		expect(url.password).toBe('');
		expect(url.searchParams.get('token')).toBeNull();
	});
});

describe('manual testing and live evaluation', () => {
	it('forces the test action to manual even when automatic mode is selected', () => {
		const automatic = new URL(buildEmbedButtonUrl(options({ mode: 'auto' })));
		const test = new URL(testEmbedButtonUrl(options({ mode: 'auto' })));
		expect(automatic.searchParams.get('mode')).toBe('auto');
		expect(test.searchParams.get('mode')).toBe('manual');
		expect(test.searchParams.get('param.region')).toBe('eu-west-1');
	});

	it('re-evaluates the newest values through the existing parameter evaluator', async () => {
		vi.useFakeTimers();
		const calls: { name: string; value: string }[][] = [];
		const evaluator = createParameterEvaluator({
			delayMs: 0,
			transport: async (inputs) => {
				calls.push(inputs);
				return { parameters: [], diagnostics: [] };
			},
			onResult: () => undefined,
		});
		evaluator.submit([{ name: 'region', value: 'us-east-1' }]);
		await vi.advanceTimersByTimeAsync(1);
		evaluator.submit([{ name: 'region', value: 'eu-west-1' }]);
		await vi.advanceTimersByTimeAsync(1);
		expect(calls).toEqual([
			[{ name: 'region', value: 'us-east-1' }],
			[{ name: 'region', value: 'eu-west-1' }],
		]);
		evaluator.dispose();
	});
});

describe('Markdown and clipboard fallback', () => {
	it('generates Markdown with the LibreDev-owned asset and absolute button URL', () => {
		const buttonUrl = buildEmbedButtonUrl(options());
		const markdown = buildEmbedMarkdown('https://libredev.example', buttonUrl);
		expect(markdown).toContain('[![Open in LibreDev]');
		expect(markdown).toContain('https://libredev.example/open-in-libredev.svg');
		expect(markdown).toContain(buttonUrl);
	});

	it('reports clipboard success and an explicit manual fallback', async () => {
		const writeText = vi.fn().mockResolvedValue(undefined);
		await expect(copyEmbedMarkdown('markdown', { writeText })).resolves.toBe(true);
		expect(writeText).toHaveBeenCalledWith('markdown');
		await expect(copyEmbedMarkdown('markdown', undefined)).resolves.toBe(false);
		await expect(
			copyEmbedMarkdown('markdown', { writeText: vi.fn().mockRejectedValue(new Error('denied')) })
		).resolves.toBe(false);
	});
});

describe('credential non-embedding', () => {
	it('omits sensitive and ephemeral values from both URL and Markdown', () => {
		const descriptors = [
			descriptor('region'),
			descriptor('api_token', { 'x-libredev': { sensitive: true } }),
			descriptor('password'),
			descriptor('one_time_code', { 'x-libredev': { ephemeral: true } }),
		];
		const buttonUrl = buildEmbedButtonUrl(
			options({
				origin: 'https://user:pass@libredev.example/?token=ambient-token',
				descriptors,
				values: {
					region: 'eu-west-1',
					api_token: 'super-secret',
					password: 'password-secret',
					one_time_code: 'one-time-secret',
				},
			})
		);
		const markdown = buildEmbedMarkdown(
			'https://user:pass@libredev.example/?token=ambient-token',
			`${buttonUrl}&token=markdown-secret`
		);
		const url = new URL(buttonUrl);
		expect(url.searchParams.get('param.region')).toBe('eu-west-1');
		expect(url.searchParams.get('param.api_token')).toBeNull();
		expect(url.searchParams.get('param.password')).toBeNull();
		expect(url.searchParams.get('param.one_time_code')).toBeNull();
		for (const secret of [
			'super-secret',
			'password-secret',
			'one-time-secret',
			'ambient-token',
			'markdown-secret',
			'user:pass',
		]) {
			expect(buttonUrl).not.toContain(secret);
			expect(markdown).not.toContain(secret);
		}
	});
});
