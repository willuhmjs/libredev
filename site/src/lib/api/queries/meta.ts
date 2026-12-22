import { queryOptions } from '@tanstack/svelte-query';
import { api } from '../client';
import { listItems } from '../list';
import type { BrandingSettings, Edge, HealthReport, LocalBuildInfo } from '../types.gen';

export const metaKeys = {
	all: ['meta'] as const,
	build: () => [...metaKeys.all, 'build'] as const,
	health: () => [...metaKeys.all, 'health'] as const,
	branding: () => [...metaKeys.all, 'branding'] as const,
	edges: () => [...metaKeys.all, 'edges'] as const,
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

export const brandingQueryOptions = () =>
	queryOptions({
		queryKey: metaKeys.branding(),
		queryFn: () => api<BrandingSettings>('/settings/branding'),
		staleTime: 300_000,
		retry: 0,
	});

/** Entry points for the navbar edges menu (M6; relays are not menu entries). */
export const edgesQueryOptions = () =>
	queryOptions({
		queryKey: metaKeys.edges(),
		queryFn: () => listItems<Edge>('/edges'),
		staleTime: 60_000,
		retry: 0,
	});
