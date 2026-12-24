import { describe, expect, it } from 'vitest';
import type { Provisioner, ProvisionerKey, ProvisionerStatus } from './api/types.gen';
import {
	NIL_PROVISIONER_KEY_ID,
	daemonKeyAssociation,
	daemonsAffectedByKeyRevocation,
	provisionerDaemonAnchor,
	provisionerDaemonHref,
	provisionerKeyAnchor,
	provisionerKeyHref,
	summarizeKeyDaemons,
} from './provisioner-associations';

function key(id: string, organizationId = 'org-a', name = id): ProvisionerKey {
	return {
		id,
		organization_id: organizationId,
		name,
		created_at: '2026-12-23T00:00:00Z',
		tags: {},
	};
}

function daemon(
	id: string,
	keyId: string,
	organizationId = 'org-a',
	status: ProvisionerStatus | null = 'idle',
	name = id
): Provisioner {
	return {
		id,
		key_id: keyId,
		organization_id: organizationId,
		name,
		status,
		api_version: '1.0',
		created_at: '2026-12-23T00:00:00Z',
		kinds: ['terraform'],
		tags: {},
		version: '1.0.0',
	};
}

describe('daemon to readable key association', () => {
	it('joins multiple keys and daemons by key id and organization', () => {
		const keys = [key('key-a', 'org-a', 'alpha'), key('key-b', 'org-a', 'beta')];
		const rows = [
			daemon('daemon-1', 'key-a'),
			daemon('daemon-2', 'key-a', 'org-a', 'busy'),
			daemon('daemon-3', 'key-b'),
		];

		expect(daemonKeyAssociation(rows[0], keys)).toMatchObject({
			kind: 'key',
			label: 'alpha',
		});
		expect(daemonKeyAssociation(rows[1], keys)).toMatchObject({
			kind: 'key',
			label: 'alpha',
		});
		expect(daemonKeyAssociation(rows[2], keys)).toMatchObject({
			kind: 'key',
			label: 'beta',
		});
	});

	it('keeps nil, empty, PSK, and session identities out of the key join', () => {
		const keys = [key('key-a', 'org-a', 'must-not-appear')];
		const cases = [
			{ keyId: NIL_PROVISIONER_KEY_ID, label: 'PSK/session identity (no key)' },
			{ keyId: '', label: 'PSK/session identity (no key)' },
			{ keyId: 'psk:key-user', label: 'Deployment PSK identity (no key)' },
			{ keyId: 'session:user-123', label: 'User session identity (no key)' },
		];

		for (const { keyId, label } of cases) {
			const association = daemonKeyAssociation({ organization_id: 'org-a', key_id: keyId }, keys);
			expect(association).toEqual({ kind: 'identity', label });
			expect(association.label).not.toContain('must-not-appear');
			expect(association.label).not.toContain('user-123');
		}

		const nullIdentity = daemonKeyAssociation(
			{ organization_id: 'org-a', key_id: null } as unknown as Pick<
				Provisioner,
				'organization_id' | 'key_id'
			>,
			keys
		);
		expect(nullIdentity).toEqual({
			kind: 'identity',
			label: 'PSK/session identity (no key)',
		});
	});

	it('never reveals a key name across organizations or through a restricted key list', () => {
		const visibleKeys = [key('shared-id', 'org-a', 'org-a-secret-name')];
		const crossOrganization = daemon('daemon-b', 'shared-id', 'org-b');
		const hidden = daemonKeyAssociation(crossOrganization, visibleKeys);
		expect(hidden).toEqual({ kind: 'hidden', label: 'Key name unavailable' });
		expect(hidden).not.toHaveProperty('key');
		expect(JSON.stringify(hidden)).not.toContain('org-a-secret-name');

		const restrictedDaemon = daemon('daemon-c', 'not-visible', 'org-a');
		const restricted = daemonKeyAssociation(restrictedDaemon, visibleKeys);
		expect(restricted).toEqual({ kind: 'hidden', label: 'Key name unavailable' });
		expect(restricted).not.toHaveProperty('key');

		const sameIdInVisibleOrganization = daemon('daemon-d', 'shared-id', 'org-b');
		const isolated = daemonKeyAssociation(sameIdInVisibleOrganization, [
			...visibleKeys,
			key('shared-id', 'org-b', 'org-b-readable-name'),
		]);
		expect(isolated).toMatchObject({ kind: 'key', label: 'org-b-readable-name' });
	});

	it('distinguishes key-name loading and failure from an authorized empty key list', () => {
		const row = daemon('daemon-1', 'key-a');
		expect(daemonKeyAssociation(row, undefined, 'loading')).toEqual({
			kind: 'loading',
			label: 'Loading key name…',
		});
		expect(daemonKeyAssociation(row, undefined, 'error')).toEqual({
			kind: 'unavailable',
			label: 'Key name unavailable',
		});
		expect(daemonKeyAssociation(row, [], 'ready')).toEqual({
			kind: 'hidden',
			label: 'Key name unavailable',
		});
	});
});

describe('key daemon summaries and unused keys', () => {
	it('counts and names only idle or busy daemons while retaining offline impact', () => {
		const alpha = key('key-a', 'org-a', 'alpha');
		const summary = summarizeKeyDaemons(alpha, [
			daemon('daemon-busy', 'key-a', 'org-a', 'busy', 'zeta'),
			daemon('daemon-idle', 'key-a', 'org-a', 'idle', 'alpha-daemon'),
			daemon('daemon-offline', 'key-a', 'org-a', 'offline', 'offline-daemon'),
			daemon('other-key', 'key-b'),
		]);

		expect(summary.associated.map((row) => row.id)).toEqual([
			'daemon-idle',
			'daemon-offline',
			'daemon-busy',
		]);
		expect(summary.active.map((row) => row.name)).toEqual(['alpha-daemon', 'zeta']);
		expect(summary.inactive.map((row) => row.name)).toEqual(['offline-daemon']);
		expect(summary.unused).toBe(false);
	});

	it('identifies a key with no visible daemon rows as unused', () => {
		const unused = summarizeKeyDaemons(key('unused-key'), [daemon('other', 'other-key')]);
		expect(unused).toMatchObject({ associated: [], active: [], inactive: [], unused: true });

		// An offline row is not active, but the key is not unused.
		const offlineOnly = summarizeKeyDaemons(key('offline-key'), [
			daemon('offline', 'offline-key', 'org-a', 'offline'),
		]);
		expect(offlineOnly.active).toEqual([]);
		expect(offlineOnly.associated).toHaveLength(1);
		expect(offlineOnly.unused).toBe(false);
	});
});

describe('revocation impact list', () => {
	it('lists exactly the visible daemons affected by this key, including offline rows', () => {
		const revoked = key('revoke-me', 'org-a', 'revoked');
		const rows = [
			daemon('z-daemon', 'revoke-me', 'org-a', 'busy', 'zeta'),
			daemon('a-daemon', 'revoke-me', 'org-a', 'offline', 'alpha'),
			daemon('other-key', 'other-key'),
			daemon('other-org', 'revoke-me', 'org-b', 'idle', 'other-organization'),
		];

		expect(daemonsAffectedByKeyRevocation(revoked, rows).map((row) => row.name)).toEqual([
			'alpha',
			'zeta',
		]);
		expect(daemonsAffectedByKeyRevocation(key('unused', 'org-a'), rows)).toEqual([]);
	});

	it('pins stable inventory anchors for daemon and key links', () => {
		expect(provisionerDaemonAnchor('daemon/1')).toBe('#daemon-daemon%2F1');
		expect(provisionerKeyAnchor('key/1')).toBe('#key-key%2F1');
		expect(provisionerDaemonHref('daemon/1')).toBe('/provisioners#daemon-daemon%2F1');
		expect(provisionerKeyHref('key/1')).toBe('/provisioners/keys#key-key%2F1');
	});
});
