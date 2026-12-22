import { queryOptions } from '@tanstack/svelte-query';
import { ApiError } from '../client';
import {
	getTemplate,
	listTemplateExamples,
	listTemplates,
	listTemplateVersions,
} from '../templates';
import type { TemplateRecord, TemplateVersionRecord } from '../templates';

export const templateKeys = {
	all: ['templates'] as const,
	list: () => [...templateKeys.all, 'list'] as const,
	byId: (id: string) => [...templateKeys.all, 'by-id', id] as const,
	byName: (name: string) => [...templateKeys.all, 'by-name', name] as const,
	versions: (id: string) => [...templateKeys.all, 'versions', id] as const,
	examples: () => [...templateKeys.all, 'examples'] as const,
};

/** `GET /templates` returns `{ items, total }` with no cursor (delivered shape). */
export const templatesQueryOptions = () =>
	queryOptions({
		queryKey: templateKeys.list(),
		queryFn: () => listTemplates(),
		staleTime: 60_000,
		retry: 0,
	});

/** Spec 02 has no name route; the delivered list is small, so filter client-side. */
export const templateByNameQueryOptions = (name: string, enabled = true) =>
	queryOptions({
		queryKey: templateKeys.byName(name),
		queryFn: async (): Promise<TemplateRecord> => {
			const { items } = await listTemplates();
			const found = items.find((template) => template.name === name);
			if (!found) {
				throw new ApiError(404, {
					message: 'Template not found or not accessible',
					code: 'NOT_FOUND',
				});
			}
			return found;
		},
		enabled: enabled && Boolean(name),
		staleTime: 60_000,
		retry: 0,
	});

export const templateByIdQueryOptions = (templateId: string | undefined, enabled = true) =>
	queryOptions({
		queryKey: templateKeys.byId(templateId ?? ''),
		queryFn: () => getTemplate(templateId ?? ''),
		enabled: enabled && Boolean(templateId),
		staleTime: 60_000,
		retry: 0,
	});

/** All versions of a template (uncursored). */
export const templateVersionsQueryOptions = (templateId: string | undefined) =>
	queryOptions({
		queryKey: templateKeys.versions(templateId ?? ''),
		queryFn: async (): Promise<TemplateVersionRecord[]> =>
			(await listTemplateVersions(templateId ?? '')).items,
		enabled: Boolean(templateId),
		retry: 0,
	});

/**
 * The template's active version, resolved through the versions list (the
 * delivered routes have no `/versions/active` GET). Callers gate on
 * `template.active_version_id` being set before enabling.
 */
export const activeTemplateVersionQueryOptions = (template: TemplateRecord | undefined) =>
	queryOptions({
		queryKey: templateKeys.versions(template?.active_version_id ? template.id : ''),
		queryFn: async (): Promise<TemplateVersionRecord> => {
			if (!template?.active_version_id) {
				throw new ApiError(404, {
					message: 'Template has no active version',
					code: 'NOT_FOUND',
				});
			}
			const found = (await listTemplateVersions(template.id)).items.find(
				(version) => version.id === template.active_version_id
			);
			if (!found) {
				throw new ApiError(404, {
					message: 'Active version not found or not accessible',
					code: 'NOT_FOUND',
				});
			}
			return found;
		},
		enabled: Boolean(template?.active_version_id),
		retry: 0,
	});

/** Embedded starter catalog (`GET /templates/examples`). */
export const templateExamplesQueryOptions = () =>
	queryOptions({
		queryKey: templateKeys.examples(),
		queryFn: listTemplateExamples,
		staleTime: 600_000,
		retry: 0,
	});
