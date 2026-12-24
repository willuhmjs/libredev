import { readFileSync } from 'node:fs';
import { render } from 'svelte/server';
import { describe, expect, it } from 'vitest';
import Drilldown from './network-session-drilldown.svelte';

describe('NetworkSessionDrilldown', () => {
	it('starts with honest loading states and loads both scoped resources', () => {
		const { body } = render(Drilldown, {
			props: { organizationId: 'org-1', sessionId: 'session-1' },
		});
		expect(body).toContain('Loading session details');
		expect(body).toContain('Loading session logs');

		const source = readFileSync(
			new URL('./network-session-drilldown.svelte', import.meta.url),
			'utf8'
		);
		expect(source).toContain('getNetworkSession(organization, session)');
		expect(source).toContain('fetchNetworkSessionLogs(organization, session');
		expect(source).toContain('after,');
		expect(source).toContain('requestGeneration');
	});
});
