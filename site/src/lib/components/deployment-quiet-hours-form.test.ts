import { render } from 'svelte/server';
import { describe, expect, it } from 'vitest';
import type {
	DeploymentQuietHoursView,
	UpdateDeploymentQuietHoursRequest,
} from '$lib/api/workspaces';
import DeploymentQuietHoursForm from './deployment-quiet-hours-form.svelte';

type FormProps = {
	value: DeploymentQuietHoursView;
	allowed: boolean;
	saving?: boolean;
	saved?: boolean;
	error?: string | null;
	permissionError?: boolean;
	onSave: (
		input: UpdateDeploymentQuietHoursRequest
	) => Promise<DeploymentQuietHoursView | null>;
};

const value: DeploymentQuietHoursView = {
	raw_schedule: 'CRON_TZ=UTC 0 2 * * *',
	allow_custom: true,
};

function html(props: Partial<FormProps> = {}): string {
	return render(DeploymentQuietHoursForm, {
		props: {
			value: props.value ?? value,
			allowed: props.allowed ?? true,
			saving: props.saving,
			saved: props.saved,
			error: props.error,
			permissionError: props.permissionError,
			onSave: props.onSave ?? (async () => value),
		},
	}).body;
}

describe('deployment quiet-hours form accessibility', () => {
	it('labels the cron and timezone inputs and exposes a named switch', () => {
		const markup = html();
		expect(markup).toContain('for="deployment-quiet-hours-schedule"');
		expect(markup).toContain('id="deployment-quiet-hours-schedule"');
		expect(markup).toContain('for="deployment-quiet-hours-timezone"');
		expect(markup).toContain('id="deployment-quiet-hours-timezone"');
		expect(markup).toContain('value="0 2 * * *"');
		expect(markup).toContain('value="UTC"');
		expect(markup).toContain('role="switch"');
		expect(markup).toContain('aria-checked="true"');
		expect(markup).toContain('aria-label="Allow custom quiet-hours schedules"');
		expect(markup).toContain('aria-describedby="deployment-quiet-hours-allow-help"');
	});

	it('describes the empty default instead of confusing it with loading', () => {
		const markup = html({ value: { raw_schedule: '', allow_custom: true } });
		expect(markup).toContain('No deployment default quiet-hours schedule is configured');
		expect(markup).toContain('data-testid="deployment-quiet-hours-empty"');
		expect(markup).not.toContain('Loading deployment quiet hours');
	});

	it('makes every control read-only without deployment update permission', () => {
		const markup = html({ allowed: false });
		expect(markup).toContain('Read-only for your account');
		expect(markup).toContain('deployment:update');
		expect(markup).toMatch(/<fieldset[^>]*disabled=""/);
		const switchTag = markup.match(/<button[^>]*role="switch"[^>]*>/)?.[0] ?? '';
		const submitTag = markup.match(/<button[^>]*type="submit"[^>]*>/)?.[0] ?? '';
		expect(switchTag).toContain('disabled=""');
		expect(submitTag).toContain('disabled=""');
	});

	it('announces saving and saved states without using an alert', () => {
		const saving = html({ saving: true });
		expect(saving).toContain('aria-busy="true"');
		expect(saving).toContain('Saving deployment quiet hours');
		expect(saving).toContain('role="status"');
		expect(saving).not.toContain('role="alert"');

		const saved = html({ saved: true });
		expect(saved).toContain('Deployment quiet hours saved.');
		expect(saved).toContain('role="status"');
		expect(saved).not.toContain('role="alert"');
	});

	it('announces save failures and associates validation help with the fields', () => {
		const markup = html({ error: 'Forbidden: deployment:update required' });
		expect(markup).toContain('role="alert"');
		expect(markup).toContain('Forbidden: deployment:update required');
		expect(markup).toContain('deployment-quiet-hours-form-error');
		expect(markup).toContain('deployment-quiet-hours-schedule-help');
		expect(markup).toContain('deployment-quiet-hours-timezone-help');
	});
});
