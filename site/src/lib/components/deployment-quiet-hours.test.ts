import { render } from 'svelte/server';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
	settings: {
		data: undefined as { raw_schedule: string; allow_custom: boolean } | undefined,
		error: null as unknown,
		isPending: true,
		isError: false,
		refetch: vi.fn(),
	},
	permission: {
		data: { allowed: true } as { allowed: boolean } | undefined,
		isError: false,
	},
	mutateAsync: vi.fn(),
	invalidateQueries: vi.fn(),
}));

vi.mock('@tanstack/svelte-query', () => ({
	queryOptions: (options: unknown) => options,
	createQuery: (factory: () => { queryKey: readonly unknown[] }) => {
		const options = factory();
		if (options.queryKey.includes('deployment-quiet-hours')) return mocks.settings;
		if (options.queryKey.includes('check')) {
			return { data: mocks.permission.data, isError: mocks.permission.isError };
		}
		return { data: undefined, isError: false };
	},
	createMutation: () => ({ mutateAsync: mocks.mutateAsync }),
	useQueryClient: () => ({ invalidateQueries: mocks.invalidateQueries }),
}));

import DeploymentQuietHours from './deployment-quiet-hours.svelte';

function renderCard(): string {
	return render(DeploymentQuietHours).body;
}

beforeEach(() => {
	mocks.settings.data = undefined;
	mocks.settings.error = null;
	mocks.settings.isPending = true;
	mocks.settings.isError = false;
	mocks.settings.refetch = vi.fn();
	mocks.permission.data = { allowed: true };
	mocks.permission.isError = false;
	mocks.mutateAsync = vi.fn();
	mocks.invalidateQueries = vi.fn();
});

describe('deployment quiet-hours administration card', () => {
	it('has an announced loading state', () => {
		const markup = renderCard();
		expect(markup).toContain('Deployment quiet hours');
		expect(markup).toContain('Loading deployment quiet hours…');
		expect(markup).toContain('role="status"');
	});

	it('has a retryable error state', () => {
		mocks.settings.isPending = false;
		mocks.settings.isError = true;
		mocks.settings.error = new Error('Deployment read denied');
		const markup = renderCard();
		expect(markup).toContain('Deployment quiet hours unavailable');
		expect(markup).toContain('Deployment read denied');
		expect(markup).toContain('role="alert"');
		expect(markup).toContain('Try again');
	});

	it('distinguishes an empty response from a loaded empty schedule', () => {
		mocks.settings.isPending = false;
		expect(renderCard()).toContain('No deployment quiet-hours settings');

		mocks.settings.data = { raw_schedule: '', allow_custom: true };
		const loaded = renderCard();
		expect(loaded).toContain('No deployment default quiet-hours schedule is configured');
		expect(loaded).not.toContain('No deployment quiet-hours settings');
	});

	it('renders loaded values and a read-only state for users without update permission', () => {
		mocks.settings.isPending = false;
		mocks.settings.data = { raw_schedule: 'CRON_TZ=UTC 0 2 * * *', allow_custom: false };
		expect(renderCard()).toContain('aria-checked="false"');

		mocks.permission.data = { allowed: false };
		const readOnly = renderCard();
		expect(readOnly).toContain('Read-only for your account');
		expect(readOnly).toContain('deployment:update');
		expect(readOnly).toMatch(/<fieldset[^>]*disabled=""/);
	});
});
