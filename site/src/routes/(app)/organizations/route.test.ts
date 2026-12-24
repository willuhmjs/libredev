import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const layout = readFileSync(new URL('./+layout.svelte', import.meta.url), 'utf8');
const memberPage = readFileSync(new URL('./+page.svelte', import.meta.url), 'utf8');
const compactLayout = layout.replace(/\s+/g, ' ');

function tab(label: string, href: string, active: string): string {
	return `{ label: '${label}', href: '${href}' as const, active: ${active}, },`;
}

/** Pin the shared navigation contract without requiring a browser test runner. */
describe('organization navigation', () => {
	it('adds an accessible Workspace sharing tab with its resolved href', () => {
		expect(layout).toContain('aria-label="Organization sections"');
		expect(compactLayout).toContain(
			tab(
				'Workspace sharing',
				'/(app)/organizations/settings/sharing',
				"$page.url.pathname.startsWith('/organizations/settings/sharing')"
			)
		);
		expect(layout).toContain('href={resolve(tab.href)}');
		expect(layout).toContain("aria-current={tab.active ? 'page' : undefined}");
		expect(layout).toContain('{tab.label}');
	});

	it('keeps Settings and Workspace sharing active states mutually exclusive', () => {
		expect(compactLayout).toContain(
			tab(
				'Settings',
				'/(app)/organizations/settings',
				"$page.url.pathname === '/organizations/settings'"
			)
		);
		expect(compactLayout).toContain(
			tab(
				'Workspace sharing',
				'/(app)/organizations/settings/sharing',
				"$page.url.pathname.startsWith('/organizations/settings/sharing')"
			)
		);
	});

	it('preserves all existing organization tabs', () => {
		expect(compactLayout).toContain(
			tab('Members', '/(app)/organizations', "$page.url.pathname === '/organizations'")
		);
		expect(compactLayout).toContain(
			tab(
				'Roles',
				'/(app)/organizations/roles',
				"$page.url.pathname.startsWith('/organizations/roles')"
			)
		);
		expect(compactLayout).toContain(
			tab(
				'OAuth apps',
				'/(app)/organizations/oauth2',
				"$page.url.pathname.startsWith('/organizations/oauth2')"
			)
		);
		expect(layout).toContain('{#each tabs as tab (tab.href)}');
	});

	it('keeps both settings tabs behind the existing RBAC visibility gate', () => {
		const gate = layout.indexOf('...(canEditSettings.data?.allowed === false');
		const settings = layout.indexOf("label: 'Settings'");
		const sharing = layout.indexOf("label: 'Workspace sharing'");
		const tabsEnd = layout.indexOf('\n\t]);', sharing);

		expect(gate).toBeGreaterThanOrEqual(0);
		expect(settings).toBeGreaterThan(gate);
		expect(sharing).toBeGreaterThan(settings);
		expect(tabsEnd).toBeGreaterThan(sharing);
		expect(layout.slice(gate, tabsEnd)).toContain("label: 'Settings'");
		expect(layout.slice(gate, tabsEnd)).toContain("label: 'Workspace sharing'");
	});
});

describe('organization member detail', () => {
	it('uses the concrete member query from the Members table', () => {
		expect(memberPage).toContain('organizationMemberQueryOptions');
		expect(memberPage).toContain('organizationMemberQueryOptions(organizationId, viewing?.user.id)');
		expect(memberPage).toContain('onclick={() => openDetail(member)}');
		expect(memberPage).toContain('memberDetail.data');
	});

	it('provides loading, error, not-found, and empty states', () => {
		expect(memberPage).toContain('pending={memberDetail.isPending}');
		expect(memberPage).toContain('error={memberDetail.error}');
		expect(memberPage).toContain('hasData={Boolean(memberDetail.data)}');
		expect(memberPage).toContain('empty={!memberDetail.data}');
		expect(memberPage).toContain('loadingText="Loading member…"');
		expect(memberPage).toContain('errorTitle="Member unavailable"');
		expect(memberPage).toContain('notFoundTitle="Member not found"');
		expect(memberPage).toContain('emptyTitle="Member unavailable"');
	});

	it('invalidates concrete member details after role updates', () => {
		expect(memberPage).toContain('organizationKeys.memberDetails(orgId)');
		expect(memberPage).toContain('await refreshMembers(orgId)');
	});
});
