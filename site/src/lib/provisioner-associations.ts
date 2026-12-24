import type { Provisioner, ProvisionerKey } from './api/types.gen';

/** The server uses the nil UUID for daemons authenticated by a PSK or session. */
export const NIL_PROVISIONER_KEY_ID = '00000000-0000-0000-0000-000000000000';

export type ProvisionerKeyQueryState = 'loading' | 'error' | 'ready';

export type DaemonKeyAssociation =
	| { kind: 'key'; key: ProvisionerKey; label: string }
	| { kind: 'identity'; label: string }
	| { kind: 'loading' | 'unavailable' | 'hidden'; label: string };

export interface KeyDaemonSummary {
	/** Every visible daemon associated with the key, including offline rows. */
	associated: Provisioner[];
	/** Idle and busy daemons are the active inventory counted by the keys table. */
	active: Provisioner[];
	/** Offline or unknown-status rows remain relevant to revocation impact. */
	inactive: Provisioner[];
	/** True only when no visible daemon row references this key. */
	unused: boolean;
}

function unscopedIdentity(keyId: string | null | undefined): 'psk' | 'session' | 'unknown' | null {
	if (!keyId || keyId === NIL_PROVISIONER_KEY_ID) return 'unknown';
	if (keyId.startsWith('psk:')) return 'psk';
	if (keyId.startsWith('session:')) return 'session';
	return null;
}

/**
 * Join one daemon to a readable key without crossing organization boundaries.
 * A missing key row is deliberately not resolved to a name: restricted PATs
 * and organization-filtered responses can both omit it.
 */
export function daemonKeyAssociation(
	daemon: Pick<Provisioner, 'organization_id' | 'key_id'>,
	keys: readonly ProvisionerKey[] | undefined,
	queryState: ProvisionerKeyQueryState = 'ready'
): DaemonKeyAssociation {
	const identity = unscopedIdentity(daemon.key_id);
	if (identity === 'psk') {
		return { kind: 'identity', label: 'Deployment PSK identity (no key)' };
	}
	if (identity === 'session') {
		return { kind: 'identity', label: 'User session identity (no key)' };
	}
	if (identity === 'unknown') {
		return { kind: 'identity', label: 'PSK/session identity (no key)' };
	}
	if (queryState === 'loading') {
		return { kind: 'loading', label: 'Loading key name…' };
	}
	if (queryState === 'error') {
		return { kind: 'unavailable', label: 'Key name unavailable' };
	}

	const key = keys?.find(
		(candidate) =>
			candidate.id === daemon.key_id && candidate.organization_id === daemon.organization_id
	);
	if (!key) return { kind: 'hidden', label: 'Key name unavailable' };
	return { kind: 'key', key, label: key.name };
}

/**
 * The complete visible revocation-impact list. Offline daemons are included
 * because they must not be able to reconnect with the revoked credential.
 */
export function daemonsAffectedByKeyRevocation(
	key: Pick<ProvisionerKey, 'id' | 'organization_id'>,
	daemons: readonly Provisioner[]
): Provisioner[] {
	return daemons
		.filter((daemon) => daemon.key_id === key.id && daemon.organization_id === key.organization_id)
		.sort((left, right) => left.name.localeCompare(right.name) || left.id.localeCompare(right.id));
}

export function isActiveProvisioner(daemon: Provisioner): boolean {
	return daemon.status === 'idle' || daemon.status === 'busy';
}

/** Summarize only rows delivered by the already-authorized daemon query. */
export function summarizeKeyDaemons(
	key: Pick<ProvisionerKey, 'id' | 'organization_id'>,
	daemons: readonly Provisioner[]
): KeyDaemonSummary {
	const associated = daemonsAffectedByKeyRevocation(key, daemons);
	const active = associated.filter(isActiveProvisioner);
	return {
		associated,
		active,
		inactive: associated.filter((daemon) => !isActiveProvisioner(daemon)),
		unused: associated.length === 0,
	};
}

export function provisionerDaemonAnchor(daemonId: string): string {
	return `#daemon-${encodeURIComponent(daemonId)}`;
}

export function provisionerKeyAnchor(keyId: string): string {
	return `#key-${encodeURIComponent(keyId)}`;
}

export function provisionerDaemonHref(daemonId: string): `/${string}` {
	return `/provisioners${provisionerDaemonAnchor(daemonId)}`;
}

export function provisionerKeyHref(keyId: string): `/${string}` {
	return `/provisioners/keys${provisionerKeyAnchor(keyId)}`;
}
