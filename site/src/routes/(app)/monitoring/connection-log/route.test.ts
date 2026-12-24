import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

/**
 * Route contract tests for `(app)/monitoring/connection-log` — the real
 * connection log. The page is a Svelte source and the suite runs in the
 * node environment, so these tests pin the executable contract: which
 * mounted endpoint it drives (the connection-log lane's server module), how
 * the opaque cursor is driven, which record kinds and links the table
 * renders, and that the placeholder copy claiming connections were only
 * visible through audit events never comes back. Behavioural coverage lives
 * in `src/lib/api/connection-log.test.ts` (wire shape),
 * `src/lib/connection-log.test.ts` (pager reducer + redaction), and
 * `crates/libredev-server/tests/connectionlog_pg.rs` (server scope).
 */

function source(file = '+page.svelte'): string {
	return readFileSync(new URL(`./${file}`, import.meta.url), 'utf8');
}

/** Strip comments so only executable code can pin the contract. */
function executable(text: string): string {
	return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
}

/** The old page claimed connections were "context only" from audit events;
 * that posture (and any "unwired" hedge) must never return. */
const FALSE_CLAIMS = [
	/not yet wired/i,
	/no connection-log polling/i,
	/shown as context only/i,
	/queryable through the audit view/i,
	/Recent audit events/i,
	/auditLogsQueryOptions/,
];

describe('connection-log route', () => {
	const page = source();
	const code = executable(page);

	it('drives the mounted connection-log endpoint through the API layer', () => {
		expect(code).toContain('getConnectionLogs');
		expect(code).toContain("from '$lib/api/connection-log'");
		// Not the audit surface: the rows come from the connection projection.
		expect(code).not.toContain('auditLogsQueryOptions');
	});

	it('pages with the opaque server cursor (reset on filters, append on load-more)', () => {
		expect(code).toContain('initialPager');
		expect(code).toContain('resetPager');
		expect(code).toContain('beginLoad');
		expect(code).toContain('applyPage');
		expect(code).toContain('applyFailure');
		// The cursor replays as `after`; the page size is the shared constant.
		expect(code).toContain('after');
		expect(code).toContain('CONNECTION_PAGE_SIZE');
		// Load-more appends (load(false)); refresh/filter reload resets (load(true)).
		expect(code).toContain('onclick={() => void load(false)}');
		expect(code).toContain('onclick={() => void load(true)}');
		expect(code).toContain('onRetry={() => void load(true)}');
	});

	it('reloads off the effect path so cursor writes cannot re-trigger it', () => {
		expect(code).toContain('queueMicrotask');
		expect(code).toContain('$effect');
	});

	it('filters by the five recorded methods with deep-linkable URL params', () => {
		expect(code).toContain("searchParams.get('method')");
		expect(code).toContain("searchParams.get('status')");
		expect(code).toContain("searchParams.get('user')");
		expect(code).toContain('parseMethodFilter');
		expect(code).toContain('parseStatusFilter');
		expect(code).toContain('parseUserFilter');
		expect(code).toContain('CONNECTION_METHODS');
		// The five server kinds are covered by the shared label table; the
		// IDE attach (reconnecting_pty) reads as a terminal/IDE method
		// (asserted in src/lib/connection-log.test.ts).
	});

	it('renders both session states with completion detail', () => {
		expect(page).toContain('data-status="ongoing"');
		expect(page).toContain('data-status="completed"');
		expect(page).toContain('Ongoing');
		expect(page).toContain('Completed');
		expect(code).toContain('formatSessionLength');
		expect(code).toContain('formatTransfer');
	});

	it('links rows to the related workspace, agent, and user', () => {
		expect(code).toContain('workspaceHref');
		expect(code).toContain('userHref');
		expect(code).toContain('agentLink');
		expect(code).toContain('workspaceLink');
		// Deleted references degrade to honest text, never dead links.
		expect(page).toContain('Deleted workspace');
		expect(page).toContain('Deleted user');
	});

	it('distinguishes unknown users from named users and deleted user records', () => {
		// Attribution, not username nullability, decides the post-0054 state.
		// The unknown branch must win even if a legacy payload has a stale name.
		const unknown = code.indexOf('row.user_id === null');
		const unknownLabel = code.indexOf('{UNKNOWN_INSIGHTS_USER_LABEL}');
		const named = code.indexOf('{:else if row.username}');
		const deleted = code.indexOf('Deleted user');
		expect(unknown).toBeGreaterThanOrEqual(0);
		expect(unknownLabel).toBeGreaterThan(unknown);
		expect(named).toBeGreaterThan(unknownLabel);
		expect(deleted).toBeGreaterThan(named);
		expect(code).toContain('{UNKNOWN_INSIGHTS_USER_NOTE}');
		expect(code).not.toContain('row.user_id ?? row.workspace_owner');
	});

	it('keeps auditor-only unknown visibility server-authoritative', () => {
		expect(page).toContain('Members see their own sessions');
		expect(page).toContain('audit_log/read');
		expect(code).toContain("resource: 'audit_log'");
		expect(code).toContain('row.user_id === null');
		// The browser must not turn an unknown row into its workspace owner or
		// otherwise make a visibility decision client-side.
		expect(code).not.toContain('row.user_id ?? row.workspace_owner');
		expect(code).not.toContain('rows.filter');
	});

	it('redacts optional destinations and preserves cursor/count paging', () => {
		expect(code).toContain('{#if row.destination}');
		expect(code).toContain('redactCredentials(row.destination)');
		expect(code).toContain('applyPage(pager, fetched)');
		expect(code).toContain('after');
		expect(code).toContain('pager.total');
		expect(code).toContain('pager.totalCap');
	});

	it('redacts credentials defensively at render time', () => {
		expect(code).toContain('redactCredentials');
	});

	it('carries loading, error, and empty states through the shared gate', () => {
		expect(code).toContain('QueryState');
		expect(page).toContain('Loading connections');
		expect(page).toContain('Connection log unavailable');
		expect(page).toContain('No connections recorded');
		expect(page).toContain('No matching connections');
	});

	it('states the owner/auditor RBAC posture the server actually applies', () => {
		expect(page).toContain('their own sessions');
		expect(page).toContain('audit_log/read');
		expect(code).toContain("resource: 'audit_log'");
	});

	it('keeps the label the shell navigation uses for this route', () => {
		// The breadcrumb (CRUMB_NAMES['connection-log']) says
		// "Connection log"; drift between nav and page is a contract break.
		expect(page).toContain('<h1 class="text-content text-lg font-semibold">Connection log</h1>');
	});

	it('keeps the current connection page and its native form controls stable', () => {
		expect(code).toContain('page.url.searchParams');
		expect(code).toContain('onsubmit={applyFilters}');
		expect(code).toContain('onclick={() => void load(false)}');
		expect(code).toContain('onclick={() => void load(true)}');
		expect(code).toContain('getConnectionLogs');
	});

	it('links onward to the audit log without pretending to be it', () => {
		expect(code).toContain("resolve('/(app)/audit')");
		expect(page).toContain('audit log');
	});

	it('drops placeholder copy claiming the surface is unwired or audit-backed', () => {
		for (const claim of FALSE_CLAIMS) expect(page).not.toMatch(claim);
	});
});
