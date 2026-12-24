import { queryOptions, type CreateMutationOptions } from '@tanstack/svelte-query';
import {
	createOAuth2Client,
	deleteOAuth2Client,
	listOAuth2Clients,
	listOAuth2ClientSecrets,
	listOAuth2Grants,
	retireOAuth2ClientSecret,
	revokeAllOAuth2Grants,
	revokeOAuth2Grant,
	rotateOAuth2ClientSecret,
	updateOAuth2Client,
	type OAuth2ClientApp,
	type OAuth2ClientCreateInput,
	type OAuth2ClientCreated,
	type OAuth2ClientSecretMetadata,
	type OAuth2ClientUpdateInput,
	type OAuth2Grant,
	type OAuth2RevokedSummary,
} from '../oauth2-apps';

// Separate root from the provider-settings queries (`['oauth2']`): the
// settings switches and the application CRUD invalidate independently.
const ALL = ['oauth2-apps'] as const;

export const oauth2AppsKeys = {
	all: ALL,
	clients: (organizationId: string) => [...ALL, 'clients', organizationId] as const,
	secrets: (organizationId: string, clientId: string) =>
		[...ALL, 'secrets', organizationId, clientId] as const,
	grants: (userId?: string) => [...ALL, 'grants', userId ?? 'me'] as const,
};

/** One organization's registered applications. */
export const oauth2ClientsQueryOptions = (organizationId: string) =>
	queryOptions({
		queryKey: oauth2AppsKeys.clients(organizationId),
		queryFn: () => listOAuth2Clients(organizationId),
		enabled: organizationId.length > 0,
		retry: 0,
	});

/** The caller's (or owner-queried subject's) authorized applications. */
export const oauth2GrantsQueryOptions = (userId?: string) =>
	queryOptions({
		queryKey: oauth2AppsKeys.grants(userId),
		queryFn: () => listOAuth2Grants(userId),
		retry: 0,
	});

/**
 * One client's credential inventory. `clientId` empty means nothing is
 * selected yet (the panel is closed), which disables the query.
 */
export const oauth2ClientSecretsQueryOptions = (organizationId: string, clientId: string) =>
	queryOptions({
		queryKey: oauth2AppsKeys.secrets(organizationId, clientId),
		queryFn: () => listOAuth2ClientSecrets(organizationId, clientId),
		enabled: organizationId.length > 0 && clientId.length > 0,
		retry: 0,
	});

export const createOAuth2ClientMutationOptions = (
	organizationId: string
): CreateMutationOptions<OAuth2ClientCreated, Error, OAuth2ClientCreateInput> => ({
	mutationKey: [...oauth2AppsKeys.clients(organizationId), 'create'] as const,
	mutationFn: (input) => createOAuth2Client(organizationId, input),
});

export const updateOAuth2ClientMutationOptions = (
	organizationId: string
): CreateMutationOptions<
	OAuth2ClientApp,
	Error,
	{ clientId: string; input: OAuth2ClientUpdateInput }
> => ({
	mutationKey: [...oauth2AppsKeys.clients(organizationId), 'update'] as const,
	mutationFn: ({ clientId, input }) => updateOAuth2Client(organizationId, clientId, input),
});

export const deleteOAuth2ClientMutationOptions = (
	organizationId: string
): CreateMutationOptions<void, Error, string> => ({
	mutationKey: [...oauth2AppsKeys.clients(organizationId), 'delete'] as const,
	mutationFn: (clientId) => deleteOAuth2Client(organizationId, clientId),
});

/**
 * Mint a REPLACEMENT credential (additive rotation — the response also
 * carries the new row's inventory id). Existing unexpired secrets keep
 * verifying; retire the predecessor explicitly when done.
 */
export const rotateOAuth2SecretMutationOptions = (
	organizationId: string
): CreateMutationOptions<{ client_secret: string; client_secret_id: string }, Error, string> => ({
	mutationKey: [...oauth2AppsKeys.clients(organizationId), 'rotate'] as const,
	mutationFn: (clientId) => rotateOAuth2ClientSecret(organizationId, clientId),
});

/** Retire ONE credential; revokes the grants issued through it alone. */
export const retireOAuth2ClientSecretMutationOptions = (
	organizationId: string
): CreateMutationOptions<void, Error, { clientId: string; secretId: string }> => ({
	mutationKey: [...oauth2AppsKeys.clients(organizationId), 'retire-secret'] as const,
	mutationFn: ({ clientId, secretId }) => retireOAuth2ClientSecret(organizationId, clientId, secretId),
});

/** Per-app grant revocation; the variables are the application's client_id. */
export const revokeOAuth2GrantMutationOptions = (): CreateMutationOptions<
	OAuth2RevokedSummary,
	Error,
	string
> => ({
	mutationKey: [...ALL, 'revoke'] as const,
	mutationFn: (clientId) => revokeOAuth2Grant(clientId),
});

/** The explicit all-apps purge (its own mutation key: the route is a separate confirmation). */
export const revokeAllOAuth2GrantsMutationOptions = (): CreateMutationOptions<
	OAuth2RevokedSummary,
	Error,
	void
> => ({
	mutationKey: [...ALL, 'revoke-all'] as const,
	mutationFn: () => revokeAllOAuth2Grants(),
});

export type { OAuth2ClientApp, OAuth2ClientSecretMetadata, OAuth2Grant };
