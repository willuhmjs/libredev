import { describe, expect, it } from 'vitest';
import type { Region } from '$lib/api/meta';
import { deploymentOptionDisplay, regionMenuItems } from './system';

function region(overrides: Partial<Region> = {}): Region {
	return {
		id: '1',
		name: 'primary',
		display_name: 'embedded',
		icon_url: '',
		healthy: true,
		path_app_url: 'https://control.example/',
		wildcard_hostname: '*.apps.example',
		subdomain_app_url: 'https://apps.example/',
		code: 'embedded',
		health: {
			status: 'ok',
			warnings: [],
			connected_peers: 1,
			expected_peers: 1,
		},
		...overrides,
	};
}

describe('deploymentOptionDisplay', () => {
	it('never renders a value attached to a redacted option', () => {
		expect(deploymentOptionDisplay({ redacted: true, value: 'root-key-must-not-render' })).toBe(
			'Redacted'
		);
	});

	it('distinguishes unset, boolean, and structured safe values', () => {
		expect(deploymentOptionDisplay({ redacted: false, value: null })).toBe('Not set');
		expect(deploymentOptionDisplay({ redacted: false, value: false })).toBe('false');
		expect(deploymentOptionDisplay({ redacted: false, value: ['openid', 'email'] })).toBe(
			'["openid","email"]'
		);
	});
});

describe('regionMenuItems', () => {
	it('includes real path and subdomain app bases with health status', () => {
		expect(regionMenuItems([region()])).toEqual([
			{
				label: 'embedded (ok) — Path apps',
				href: 'https://control.example/',
				disabled: false,
			},
			{
				label: 'embedded (ok) — Subdomain apps',
				href: 'https://apps.example/',
				disabled: false,
			},
		]);
	});

	it('keeps unhealthy regions visible but disables their links', () => {
		const items = regionMenuItems([
			region({
				healthy: false,
				health: {
					status: 'error',
					warnings: ['LMESH02'],
					connected_peers: 0,
					expected_peers: 1,
				},
			}),
		]);
		expect(items).toHaveLength(2);
		for (const item of items) {
			expect(item.label).toContain('(error)');
			expect(item.href).toBeUndefined();
			expect(item.disabled).toBe(true);
		}
	});

	it('omits unavailable app forms', () => {
		expect(regionMenuItems([region({ path_app_url: '', subdomain_app_url: null })])).toEqual([]);
	});
});
