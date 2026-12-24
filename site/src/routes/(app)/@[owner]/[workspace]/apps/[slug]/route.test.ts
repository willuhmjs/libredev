import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const page = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');

describe('workspace app route management and embed preservation', () => {
	it('mounts the management workflow without replacing the embed route', () => {
		expect(page).toContain('WorkspaceAppManager');
		expect(page).toContain('managementOpen');
		expect(page).toContain('Manage apps');
		expect(page).toContain('resolveAppEmbedSrc');
		expect(page).toContain('<iframe');
		expect(page).toContain('src={frameSrc}');
	});

	it('retains the existing loading, offline, unavailable, and command-app states', () => {
		expect(page).toContain('Loading {slug}…');
		expect(page).toContain("embed?.state === 'offline'");
		expect(page).toContain("embed?.state === 'unavailable'");
		expect(page).toContain('Nothing to embed');
		expect(page).toContain('This app is a command app and runs in the terminal instead.');
	});

	it('passes workspace RBAC and template cap context to the manager', () => {
		expect(page).toContain('canUpdate={ws.can_update}');
		expect(page).toContain('templateId={ws.template_id}');
		expect(page).toContain('initialAgentId={agent?.id}');
		expect(page).toContain('initialSlug={slug}');
	});
});
