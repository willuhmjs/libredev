import { queryOptions, type CreateMutationOptions } from '@tanstack/svelte-query';
import { ApiError } from '../client';
import {
	listTemplatePresets,
	listTemplateVersionPresets,
	type TemplatePreset,
} from '../prebuilds';
import {
	deleteTemplate,
	getTemplate,
	getTemplateVersionResources,
	getTemplateVersionSource,
	getTemplateVersionVariables,
	listTemplateExamples,
	listTemplates,
	listTemplateVersionParameters,
	listTemplateVersions,
	setTemplateVersionArchived,
	updateTemplate,
} from '../templates';
import type {
	TemplateClassicVariable,
	TemplateRecord,
	TemplateSource,
	TemplateVersionRecord,
	UpdateTemplateInput,
} from '../templates';
import type { Resource, TemplateVersionParameter } from '../types.gen';
import { resolveTemplateName } from '../../template-identity';
import { getTemplateSchedule, type TemplateScheduleView } from '../workspaces';

export const templateKeys = {
	all: ['templates'] as const,
	list: () => [...templateKeys.all, 'list'] as const,
	byId: (id: string) => [...templateKeys.all, 'by-id', id] as const,
	/**
	 * Name-addressed lookups are organization-scoped: names are unique per
	 * organization only, so the organization id (and any pinned template id)
	 * is part of the cache key. Two organizations carrying the same template
	 * name get distinct cache entries, and an id-pinned navigation can never
	 * be served from an unpinned lookup of the same (organization, name).
	 */
	byName: (name: string, organizationId: string, expectedTemplateId = '') =>
		expectedTemplateId
			? ([...templateKeys.all, 'by-name', organizationId, expectedTemplateId, name] as const)
			: ([...templateKeys.all, 'by-name', organizationId, name] as const),
	/**
	 * The remaining keys address rows by globally-unique ids (template,
	 * version), so they are organization-safe by construction: the only
	 * lookup whose result could cross organizations was `byName`, and once
	 * that resolves strictly, every dependent read/mutation below is keyed
	 * by — and issued against — the resolved template's own id.
	 */
	versions: (id: string) => [...templateKeys.all, 'versions', id] as const,
	resources: (versionId: string) => [...templateKeys.all, 'resources', versionId] as const,
	variables: (templateId: string, versionId: string) =>
		[...templateKeys.all, 'variables', templateId, versionId] as const,
	parameters: (templateId: string, versionId: string) =>
		[...templateKeys.all, 'parameters', templateId, versionId] as const,
	presets: (templateId: string) => [...templateKeys.all, 'presets', templateId] as const,
	versionPresets: (templateId: string, versionId: string) =>
		[...templateKeys.all, 'presets', templateId, versionId] as const,
	source: (templateId: string, versionId: string) =>
		[...templateKeys.all, 'source', templateId, versionId] as const,
	examples: () => [...templateKeys.all, 'examples'] as const,
	schedule: (id: string) => [...templateKeys.all, 'schedule', id] as const,
};

/** `GET /templates` returns `{ items, total }` with no cursor (delivered shape). */
export const templatesQueryOptions = () =>
	queryOptions({
		queryKey: templateKeys.list(),
		queryFn: () => listTemplates(),
		staleTime: 60_000,
		retry: 0,
	});

/** Options for the strict by-name lookup: the id a link pinned, and gating. */
export interface TemplateByNameOptions {
	/**
	 * Template id the navigation carried (`?template=`). When set, the
	 * resolved row must be exactly this id — a template deleted and
	 * recreated under the same name errors instead of silently retargeting.
	 */
	expectedTemplateId?: string;
	enabled?: boolean;
}

/**
 * Resolve one name-addressed template inside one organization. Spec 02 has
 * no name route, so this rides the organization-filtered delivered list
 * (`GET /templates?organization=<id>`, which `handlers.rs` scopes to exactly
 * that organization) and requires exactly one case-insensitive name match:
 * zero is a 404, a duplicate listing is a fail-closed 409, and an id-pin
 * mismatch is a 409 — never a first-match row and never a same-named
 * template from another organization. Disabled until both name and
 * organization are known; pages render their loading/no-organization states
 * then (see `useTemplateIdentity`).
 */
export const templateByNameQueryOptions = (
	name: string,
	organizationId: string,
	{ expectedTemplateId = '', enabled = true }: TemplateByNameOptions = {}
) =>
	queryOptions({
		queryKey: templateKeys.byName(name, organizationId, expectedTemplateId),
		queryFn: async (): Promise<TemplateRecord> => {
			if (!organizationId) {
				throw new ApiError(400, {
					message: 'Choose an organization before opening this template by name.',
					code: 'ORGANIZATION_REQUIRED',
				});
			}
			const { items } = await listTemplates(organizationId);
			const resolution = resolveTemplateName(items, name);
			if (resolution.status === 'not-found') {
				throw new ApiError(404, {
					message: `No template named "${name}" exists in this organization. Switch organizations or pick it from the templates list.`,
					code: 'NOT_FOUND',
				});
			}
			if (resolution.status === 'ambiguous') {
				throw new ApiError(409, {
					message: `${resolution.matches.length} templates in this organization match the name "${name}"; pick one from the templates list.`,
					code: 'AMBIGUOUS_TEMPLATE_NAME',
				});
			}
			if (expectedTemplateId && resolution.template.id !== expectedTemplateId) {
				throw new ApiError(409, {
					message:
						'The template at this address is not the one you navigated from — it may have been deleted and recreated under the same name. Pick it from the templates list.',
					code: 'TEMPLATE_IDENTITY_MISMATCH',
				});
			}
			return resolution.template;
		},
		enabled: enabled && Boolean(name) && Boolean(organizationId),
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

/** Declared import resources for one version; fetched only when its tab is open. */
export const templateVersionResourcesQueryOptions = (
	versionId: string | undefined,
	enabled = true
) =>
	queryOptions({
		queryKey: templateKeys.resources(versionId ?? ''),
		queryFn: (): Promise<Resource[]> => getTemplateVersionResources(versionId ?? ''),
		enabled: enabled && Boolean(versionId),
		staleTime: 60_000,
		retry: 0,
	});

/** Classic variable settings for one version; the server enforces manage access. */
export const templateVersionVariablesQueryOptions = (
	templateId: string | undefined,
	versionId: string | undefined
) =>
	queryOptions({
		queryKey: templateKeys.variables(templateId ?? '', versionId ?? ''),
		queryFn: async (): Promise<TemplateClassicVariable[]> =>
			getTemplateVersionVariables(templateId ?? '', versionId ?? ''),
		enabled: Boolean(templateId && versionId),
		retry: 0,
	});

/** Editable text files from one version's immutable source archive. */
export const templateVersionSourceQueryOptions = (
	templateId: string | undefined,
	versionId: string | undefined,
	enabled = true
) =>
	queryOptions({
		queryKey: templateKeys.source(templateId ?? '', versionId ?? ''),
		queryFn: async (): Promise<TemplateSource> =>
			getTemplateVersionSource(templateId ?? '', versionId ?? ''),
		enabled: enabled && Boolean(templateId && versionId),
		retry: 0,
	});

/**
 * Rich parameter schema of one version (creation-time prompts): `{ name,
 * schema }` JSON Schema documents in display order. Gated on template
 * visibility server-side, so any user who can create can load them.
 */
export const templateVersionParametersQueryOptions = (
	templateId: string | undefined,
	versionId: string | undefined
) =>
	queryOptions({
		queryKey: templateKeys.parameters(templateId ?? '', versionId ?? ''),
		queryFn: async (): Promise<TemplateVersionParameter[]> =>
			listTemplateVersionParameters(templateId ?? '', versionId ?? ''),
		enabled: Boolean(templateId && versionId),
		staleTime: 60_000,
		retry: 0,
	});

/**
 * Presets of the template's ACTIVE version through the compatibility route
 * (`GET /templates/{id}/presets`). Prefer {@link templateVersionPresetsQueryOptions}
 * for creation forms: the server only accepts a `preset_id` naming a preset
 * of the *built* version, so a form that can pin a version must enumerate
 * that version's own presets, keyed by template AND version. This options
 * builder stays for the un-pinned default enumeration and existing callers.
 */
export const templatePresetsQueryOptions = (templateId: string | undefined, enabled = true) =>
	queryOptions({
		queryKey: templateKeys.presets(templateId ?? ''),
		queryFn: async (): Promise<TemplatePreset[]> => listTemplatePresets(templateId ?? ''),
		enabled: enabled && Boolean(templateId),
		staleTime: 60_000,
		retry: 0,
	});

/**
 * Presets of ONE specific version (`GET /templates/{id}/versions/{versionId}/
 * presets`) — keyed by template AND version so a pinned older version's
 * listing can never be served from (or into) the active version's cache.
 * Disabled while either id is missing; an empty version answers the empty
 * array, which keeps the picker hidden rather than stale.
 */
export const templateVersionPresetsQueryOptions = (
	templateId: string | undefined,
	versionId: string | undefined
) =>
	queryOptions({
		queryKey: templateKeys.versionPresets(templateId ?? '', versionId ?? ''),
		queryFn: async (): Promise<TemplatePreset[]> =>
			listTemplateVersionPresets(templateId ?? '', versionId ?? ''),
		enabled: Boolean(templateId && versionId),
		staleTime: 60_000,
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

/**
 * `PATCH /templates/{id}`; validation, RBAC, rename-gate, and name-conflict
 * errors render inline from the ApiError envelope.
 */
export const updateTemplateMutationOptions = (
	templateId: string | undefined
): CreateMutationOptions<TemplateRecord, Error, UpdateTemplateInput> => ({
	mutationKey: [...templateKeys.all, 'update', templateId ?? ''] as const,
	mutationFn: (input) => {
		if (!templateId) throw new Error('Missing template id');
		return updateTemplate(templateId, input);
	},
});

/**
 * `DELETE /templates/{id}`. Input carries `force`; a non-forced delete
 * rejects with a 409 whose message lists the live workspaces.
 */
export const deleteTemplateMutationOptions = (
	templateId: string | undefined
): CreateMutationOptions<void, Error, { force?: boolean }> => ({
	mutationKey: [...templateKeys.all, 'delete', templateId ?? ''] as const,
	mutationFn: (input) => {
		if (!templateId) throw new Error('Missing template id');
		return deleteTemplate(templateId, input);
	},
});

/** One version's archive flag; archiving the active version rejects 409. */
export const setTemplateVersionArchivedMutationOptions = (
	templateId: string | undefined
): CreateMutationOptions<
	TemplateVersionRecord,
	Error,
	{ versionId: string; archived: boolean }
> => ({
	mutationKey: [...templateKeys.all, 'archive', templateId ?? ''] as const,
	mutationFn: ({ versionId, archived }) => {
		if (!templateId) throw new Error('Missing template id');
		return setTemplateVersionArchived(templateId, versionId, archived);
	},
});

/**
 * `GET /templates/{id}/schedule`. The view answers the lifecycle-policy
 * columns verbatim (same live values as the row), and its key sits under
 * `templateKeys.all` so every template write invalidates it too.
 */
export const templateScheduleQueryOptions = (templateId: string | undefined, enabled = true) =>
	queryOptions<TemplateScheduleView>({
		queryKey: templateKeys.schedule(templateId ?? ''),
		queryFn: () => getTemplateSchedule(templateId ?? ''),
		enabled: enabled && Boolean(templateId),
		staleTime: 30_000,
		retry: 0,
	});
