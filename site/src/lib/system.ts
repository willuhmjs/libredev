import type { DeploymentOption, Region } from '$lib/api/meta';

export interface RegionMenuItem {
	label: string;
	href?: string;
	disabled?: boolean;
}

/** Format a configuration value without ever rendering a redacted payload. */
export function deploymentOptionDisplay(
	option: Pick<DeploymentOption, 'redacted' | 'value'>
): string {
	if (option.redacted) return 'Redacted';
	if (option.value === null) return 'Not set';
	if (typeof option.value === 'object') return JSON.stringify(option.value);
	return String(option.value);
}

/**
 * Build direct app-base links for the navbar. Unhealthy regions remain visible
 * with their real status but are disabled, matching the region-picker contract.
 */
export function regionMenuItems(regions: Region[]): RegionMenuItem[] {
	return regions.flatMap((region) => {
		const label = `${region.display_name} (${region.health.status})`;
		const items: RegionMenuItem[] = [];
		if (region.path_app_url) {
			items.push({
				label: `${label} — Path apps`,
				href: region.healthy ? region.path_app_url : undefined,
				disabled: !region.healthy,
			});
		}
		if (region.subdomain_app_url) {
			items.push({
				label: `${label} — Subdomain apps`,
				href: region.healthy ? region.subdomain_app_url : undefined,
				disabled: !region.healthy,
			});
		}
		return items;
	});
}
