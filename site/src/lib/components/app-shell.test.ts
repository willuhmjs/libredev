import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/**
 * Navigation contract for the app shell. The shell is one Svelte source and
 * the suite runs in the node environment, so these tests pin the executable
 * contract of the sidebar: the Audit-section surface (audit log plus the
 * Agent Firewall decision trail), the real permission resources that gate
 * each entry (matching `crates/libredev-server/src/authorization/model.rs`),
 * and the shared desktop/mobile rendering that keeps the two behaviors in
 * lockstep.
 */

function source(): string {
	return readFileSync(new URL('./app-shell.svelte', import.meta.url), 'utf8');
}

function executable(text: string): string {
	return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
}

interface InboxEntry {
	title: string;
	read: boolean;
}

interface BellItem {
	label: string;
	href?: string;
	disabled?: boolean;
	separator?: boolean;
}

/** Evaluate the shell's own bell-menu derivation with representative inbox data. */
function bellItems(inbox: InboxEntry[]): BellItem[] {
	const expression = source().match(/const bellItems = \$derived\((\[[\s\S]*?\n\t\])\);/)?.[1];
	if (!expression) throw new Error('bellItems derivation not found');
	return Function('inbox', `return (${expression});`)({ data: inbox }) as BellItem[];
}

describe('app-shell navigation', () => {
	const shell = source();
	const code = executable(shell);

	it('gates the Audit entry on audit_log read', () => {
		expect(code).toContain(
			"{ label: 'Audit', href: '/audit', permission: { action: 'read', resource: 'audit_log' } }"
		);
	});

	it('adds Network decisions to the Audit section on the agent_firewall resource', () => {
		// The resource string must match `resources::AGENT_FIREWALL`
		// (authorization/model.rs); a typo would silently never grant.
		expect(code).toContain("resource: 'agent_firewall'");
		expect(code).toContain("label: 'Network decisions'");
		expect(code).toContain("href: '/audit/network'");
		expect(code).toContain("action: 'read'");
		// Sits in the same NAV list, immediately after Audit.
		const auditIndex = code.indexOf("href: '/audit',");
		const networkIndex = code.indexOf("href: '/audit/network',");
		const monitoringIndex = code.indexOf("href: '/monitoring',");
		expect(auditIndex).toBeGreaterThan(-1);
		expect(networkIndex).toBeGreaterThan(auditIndex);
		expect(networkIndex).toBeLessThan(monitoringIndex);
	});

	it('renders one nav list shared by desktop and mobile with identical gating', () => {
		// One snippet, two hosts: the desktop aside and the mobile dialog.
		const renders = shell.match(/\{@render primaryNav\(/g) ?? [];
		expect(renders.length).toBe(2);
		expect(shell).toContain('aria-label="Mobile navigation"');
		// The RBAC rule stays "only a definitive denial hides the entry";
		// the gated entry rides it (no bespoke condition for the new link).
		expect(code).toContain('return result ? result.allowed : true');
		expect(code).toContain('{#each nav as item (item.href)}');
		expect(code).toContain('{#if can(item)}');
		// Mobile drawer closes on navigation for every shared entry.
		expect(code).toContain('onclick={() => (mobileNavOpen = false)}');
	});

	it('names the deep path segment in the breadcrumb map', () => {
		expect(code).toContain("network: 'Network decisions'");
		expect(code).toContain("audit: 'Audit log'");
	});

	it('keeps active-state nesting honest for /audit and /audit/network', () => {
		// isActive marks prefix children; both entries light up on the trail
		// page, matching how System/OAuth2 already behave (shared rule).
		expect(code).toContain('return path.startsWith(`${href}/`)');
		expect(code).toContain("href: '/system/oauth2'");
		expect(code).toContain("aria-current={isActive(item.href) ? 'page' : undefined}");
	});

	it('keeps notification settings discoverable with an empty inbox', () => {
		const items = bellItems([]);
		expect(items).toContainEqual({ label: 'No notifications', disabled: true });
		expect(items).toContainEqual({
			label: 'Notification settings',
			href: '/@me/settings/notifications',
		});
	});

	it('keeps notification settings discoverable with a nonempty inbox', () => {
		const items = bellItems([{ title: 'Build finished', read: false }]);
		expect(items).toContainEqual({ label: 'Build finished (new)', disabled: true });
		expect(items).toContainEqual({
			label: 'Notification settings',
			href: '/@me/settings/notifications',
		});
	});

	it('keeps notification settings menu links keyboard navigable', () => {
		const dropdown = readFileSync(new URL('./ui/dropdown-menu.svelte', import.meta.url), 'utf8');
		expect(dropdown).toContain('role="menuitem"');
		expect(dropdown).toContain('href={resolve(item.href)}');
		expect(dropdown).not.toContain('tabindex={-1}');
	});

	it('exposes CLI installation as a keyboard-navigable account-menu link', () => {
		expect(code).toContain("{ label: 'Install CLI', href: '/install' }");
		const dropdown = readFileSync(new URL('./ui/dropdown-menu.svelte', import.meta.url), 'utf8');
		expect(dropdown).toContain('role="menuitem"');
		expect(dropdown).toContain('href={resolve(item.href)}');
		expect(dropdown).not.toContain('tabindex={-1}');
	});
});
