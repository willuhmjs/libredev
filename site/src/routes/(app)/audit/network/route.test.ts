import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/**
 * Route contract tests for `(app)/audit/network` — the network-decision
 * timeline. The page is a Svelte source and the suite runs in the node
 * environment, so these tests pin the executable contract: which mounted
 * endpoints it drives (the firewall lane's server module), how the sequence
 * cursor is driven, how owner/auditor RBAC is reflected in copy and policy
 * gating, and that "not yet wired" placeholder copy never comes back.
 * Behavioural coverage lives in `src/lib/api/firewall.test.ts` (wire shape),
 * `src/lib/firewall-timeline.test.ts` (cursor reducer + redaction), and
 * `src/lib/components/network-decision-timeline.test.ts` (rendering).
 */

function source(file = '+page.svelte'): string {
	return readFileSync(new URL(`./${file}`, import.meta.url), 'utf8');
}

/** Strip comments so only executable code can pin the contract. */
function executable(text: string): string {
	return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
}

/** Placeholders claiming the surface is unwired must never return. */
const FALSE_CLAIMS = [
	/not yet wired/i,
	/endpoints are not served/i,
	/lands with the firewall API/i,
	/coming soon with the firewall API/i,
];

describe('network decision timeline route', () => {
	const page = source();
	const code = executable(page);

	it('drives the mounted organization trail endpoint through the API layer', () => {
		expect(code).toContain('fetchOrganizationDecisions');
		expect(code).toContain('organizationId');
		expect(code).toContain('useOrganizationContext');
	});

	it('pages with the server sequence cursor (reset on filters, append on load-more)', () => {
		expect(code).toContain('initialTimeline');
		expect(code).toContain('resetTimeline');
		expect(code).toContain('beginLoad');
		expect(code).toContain('applyPage');
		expect(code).toContain('applyFailure');
		// The cursor replays as `after`; the page size is the shared constant.
		expect(code).toContain('after');
		expect(code).toContain('TIMELINE_PAGE_SIZE');
		// Load-more appends (load(false)); refresh/reload resets (load(true)).
		expect(code).toContain('onloadmore={() => void load(false)}');
		expect(code).toContain('onretry={() => void load(true)}');
	});

	it('reloads off the effect path so cursor writes cannot re-trigger it', () => {
		expect(code).toContain('queueMicrotask');
		expect(code).toContain('$effect');
	});

	it('supports decision and agent focus with deep-linkable URL params', () => {
		expect(code).toContain("searchParams.get('decision')");
		expect(code).toContain('parseDecisionFilter');
		expect(code).toContain("searchParams.get('agent_id')");
		expect(code).toContain('onclearagent={clearAgent}');
	});

	it('gates the policy panel on agent_firewall/read and degrades honestly', () => {
		expect(code).toContain("resource: 'agent_firewall'");
		expect(code).toContain('authorizationCheckQueryOptions');
		expect(code).toContain('firewallPolicyQueryOptions');
		expect(code).toContain('policySummary');
		// Without the grant the note says what is hidden — and what is not.
		expect(code).toContain('data-policy-hidden');
		expect(page).toContain('Policy visibility requires');
		expect(page).toContain('still covers every decision your role can read');
	});

	it('links to the policy context surfaces (publish history + audit log)', () => {
		expect(code).toContain('firewallPolicyVersionsQueryOptions');
		expect(page).toContain('Publish history');
		expect(code).toContain("resolve('/(app)/audit')");
		expect(page).toContain('Policy audit events');
	});

	it('states the owner/auditor RBAC posture the server actually applies', () => {
		expect(page).toContain('Members see their');
		expect(page).toContain('audit_log/read');
	});

	it('carries the label the shell navigation uses for this route', () => {
		// The sidebar entry and the breadcrumb (CRUMB_NAMES.network) both say
		// "Network decisions"; drift between nav and page is a contract break.
		expect(page).toContain('<h1 class="text-content text-lg font-semibold">Network decisions</h1>');
	});

	it('renders through the shared timeline component (redaction lives there)', () => {
		expect(code).toContain('NetworkDecisionTimeline');
		expect(code).toContain('rows={timeline.rows}');
		expect(code).toContain('truncated={timeline.truncated}');
	});

	it('keeps a no-organization state for the switcher-empty window', () => {
		expect(code).toContain('!organizationId');
		expect(page).toContain('No organization selected');
	});

	it('wires row session ids to the scoped session drill-down', () => {
		expect(code).toContain('onselectsession');
		expect(code).toContain('selectedSession');
		expect(code).toContain('NetworkSessionDrilldown');
		expect(code).toContain('selectedSession.organizationId === organizationId');
		expect(page).toContain('onclose={() => (selectedSession = null)}');
	});

	it('drops placeholder copy claiming the surface is unwired', () => {
		for (const claim of FALSE_CLAIMS) expect(page).not.toMatch(claim);
	});
});
