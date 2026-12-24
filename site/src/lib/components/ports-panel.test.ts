import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const source = readFileSync(new URL('./ports-panel.svelte', import.meta.url), 'utf8');

describe('PortsPanel port-sharing UI contract', () => {
	it('is keyed by workspace id and reaches the template for the cap', () => {
		expect(source).toContain('workspaceId: string;');
		expect(source).toContain('templateByIdQueryOptions(templateId)');
		expect(source).toContain('portSharesQueryOptions(workspaceId)');
	});

	it('does not link port sharing to the collaborator ACL settings page', () => {
		expect(source).not.toContain('settings/sharing');
		expect(source).toContain('not the workspace collaborator ACL');
	});

	it('explains the template cap for every level through the shared helper', () => {
		expect(source).toContain('portShareCapExplanation(cap)');
		expect(source).toContain('data-port-share-cap={cap ?? \'unknown\'}');
		expect(source).toContain('portShareLevelAllowed(level, cap)');
	});

	it('retains loading, permission, error, and empty states for the share list', () => {
		expect(source).toContain('Loading port shares…');
		expect(source).toContain('sharesForbidden');
		expect(source).toContain('Workspace read permission is required to list port shares.');
		expect(source).toContain('role="alert"');
		expect(source).toContain('Port shares unavailable:');
		expect(source).toContain('No shared ports');
	});

	it('lists, creates, updates, and revokes through the shared mutations', () => {
		expect(source).toContain('upsertPortShareMutationOptions(workspaceId, queryClient)');
		expect(source).toContain('deletePortShareMutationOptions(workspaceId, queryClient)');
		expect(source).toContain('upsertShare.mutateAsync');
		expect(source).toContain('revokeShare.mutateAsync');
		expect(source).toContain('onclick={() => void updateShare(share)}');
		expect(source).toContain('onclick={() => void createShare()}');
		expect(source).toContain('onclick={() => void confirmRevoke(share.agentName, share.port)}');
	});

	it('confirms a revoke accessibly before dropping access', () => {
		expect(source).toContain('role="alertdialog"');
		expect(source).toContain('aria-label={`Revoke the share on ${share.agentName} port ${share.port}?`}');
		expect(source).toContain('Confirm revoke');
		expect(source).toContain('Cancel');
	});

	it('honors the delegable-level vocabulary and the owner refusal', () => {
		expect(source).toContain('DELEGABLE_PORT_SHARE_LEVELS');
		expect(source).toContain('isDelegableLevel(share.shareLevel)');
		expect(source).toContain('not writable here; revoking still works');
	});

	it('states the server-side creation limits next to the create form', () => {
		expect(source).toContain('Ports 9-65535 (0-8 are reserved)');
		expect(source).toContain('replaces its level and protocol');
	});

	it('keeps dev container children as first-class listeners and share targets', () => {
		// Children are retained, never re-filtered out of the panel: each
		// renders its own listening-ports card and appears in the share
		// selector next to the roots, annotated with its parent.
		expect(source).toContain(
			'const childAgents = $derived(agents.filter((agent) => Boolean(agent.parent_id)));'
		);
		expect(source).toContain('<optgroup label="Dev container agents">');
		expect(source).toContain('note={`dev container · under ${parentLabel(agent)}`}');
		expect(source).toContain('disabled={agents.length === 0}');
		expect(source).toContain('(under {parentLabel(agent)})');
	});

	it('keeps the root-only default for the share agent and the honest empty state', () => {
		expect(source).toContain("const draftAgentName = $derived(draftAgent || (rootAgents[0]?.name ?? ''));");
		expect(source).toContain('No agents on the latest build.');
		expect(source).toContain('Choose an agent (no root default)');
	});
});
