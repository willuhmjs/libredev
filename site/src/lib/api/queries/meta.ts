import {
	queryOptions,
	type CreateMutationOptions,
	type QueryClient,
} from '@tanstack/svelte-query';
import { api } from '../client';
import { getDeploymentConfig, listRegions } from '../meta';
import { getHealthSettings, updateHealthSettings, type HealthSettings } from '../health';
import {
	getDeploymentQuietHours,
	updateDeploymentQuietHours,
	type DeploymentQuietHoursView,
	type UpdateDeploymentQuietHoursRequest,
} from '../workspaces';
import type { BrandingSettings, HealthReport, LocalBuildInfo } from '../types.gen';
import { workspaceKeys } from './workspaces';

export const metaKeys = {
	all: ['meta'] as const,
	build: () => [...metaKeys.all, 'build'] as const,
	health: () => [...metaKeys.all, 'health'] as const,
	healthSettings: () => [...metaKeys.all, 'health-settings'] as const,
	branding: () => [...metaKeys.all, 'branding'] as const,
	regions: () => [...metaKeys.all, 'regions'] as const,
	deploymentConfig: () => [...metaKeys.all, 'deploymentConfig'] as const,
	deploymentQuietHours: () => [...metaKeys.all, 'deployment-quiet-hours'] as const,
};

/** Local build identity; served without authentication. */
export const buildInfoQueryOptions = () =>
	queryOptions({
		queryKey: metaKeys.build(),
		queryFn: () => api<LocalBuildInfo>('/buildinfo'),
		staleTime: 300_000,
		retry: 0,
	});

/** Authenticated deployment health report; polled without blocking navigation. */
export const healthQueryOptions = () =>
	queryOptions({
		queryKey: metaKeys.health(),
		queryFn: () => api<HealthReport>('/health'),
		refetchInterval: 30_000,
		retry: 0,
		staleTime: 15_000,
	});

/**
 * Persisted mute list for the System Health mute controls. Short stale
 * window (15 s) and no retries, matching the OAuth2 settings pattern: the
 * page is a write surface, and a stale view of what is muted is worse than
 * one extra GET.
 */
export const healthSettingsQueryOptions = () =>
	queryOptions({
		queryKey: metaKeys.healthSettings(),
		queryFn: getHealthSettings,
		staleTime: 15_000,
		retry: 0,
	});

/** The mute list goes up in one replace; the body IS the variables. */
export const updateHealthSettingsMutationOptions = (): CreateMutationOptions<
	HealthSettings,
	Error,
	HealthSettings
> => ({
	mutationKey: [...metaKeys.all, 'update-health-settings'] as const,
	mutationFn: (settings) => updateHealthSettings(settings),
});

export const brandingQueryOptions = () =>
	queryOptions({
		queryKey: metaKeys.branding(),
		queryFn: () => api<BrandingSettings>('/settings/branding'),
		staleTime: 300_000,
		retry: 0,
	});

/** Authenticated region and app-base entry points for the navbar menu. */
export const regionsQueryOptions = () =>
	queryOptions({
		queryKey: metaKeys.regions(),
		queryFn: listRegions,
		staleTime: 60_000,
		retry: 0,
	});

/** RBAC-gated, secret-safe deployment configuration for the System page. */
export const deploymentConfigQueryOptions = () =>
	queryOptions({
		queryKey: metaKeys.deploymentConfig(),
		queryFn: getDeploymentConfig,
		staleTime: 60_000,
		retry: 0,
	});

/** Deployment-wide default quiet hours and the custom-schedule allowance. */
export const deploymentQuietHoursQueryOptions = () =>
	queryOptions({
		queryKey: metaKeys.deploymentQuietHours(),
		queryFn: getDeploymentQuietHours,
		staleTime: 15_000,
		retry: 0,
	});

export const updateDeploymentQuietHoursMutationOptions = (): CreateMutationOptions<
	DeploymentQuietHoursView,
	Error,
	UpdateDeploymentQuietHoursRequest
> => ({
	mutationKey: [...metaKeys.all, 'update-deployment-quiet-hours'] as const,
	mutationFn: (input) => updateDeploymentQuietHours(input),
});

/**
 * Refresh both the administration document and per-user quiet-hours views,
 * which resolve against the deployment default and custom-schedule allowance.
 */
export async function invalidateDeploymentQuietHoursQueries(
	queryClient: QueryClient
): Promise<void> {
	await Promise.all([
		queryClient.invalidateQueries({ queryKey: metaKeys.deploymentQuietHours() }),
		queryClient.invalidateQueries({ queryKey: workspaceKeys.all }),
	]);
}
