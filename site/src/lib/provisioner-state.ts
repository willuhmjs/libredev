/**
 * Presentation decisions for the provisioner inventory page. The three quiet
 * states must never collapse into each other: a failed inventory request is
 * never presented as “no daemons”, and an inventory API this deployment does
 * not serve at all is never presented as an empty fleet (a mounted list
 * route answers 200 even when empty, so a 404/503/unreachable means
 * unavailable — see `errorPresentation` in `status.ts`).
 */

import type { Provisioner } from './api/types.gen';
import { errorPresentation } from './status';
import { formatRelativeTime } from './time';

export type ProvisionerInventoryState = 'loading' | 'unavailable' | 'error' | 'empty' | 'listed';

export interface ProvisionerInventoryInput {
	pending: boolean;
	error: unknown;
	hasData: boolean;
	daemonCount: number;
}

/** Resolve which state the page presents, mirroring QueryState precedence. */
export function resolveProvisionerInventoryState(
	input: ProvisionerInventoryInput
): ProvisionerInventoryState {
	if (input.pending && !input.hasData) return 'loading';
	if (input.error && !input.hasData) {
		return errorPresentation(input.error, true).kind === 'unavailable' ? 'unavailable' : 'error';
	}
	return input.daemonCount > 0 ? 'listed' : 'empty';
}

export const PROVISIONER_UNAVAILABLE_TITLE = 'Provisioner inventory not available';
export const PROVISIONER_UNAVAILABLE_DESCRIPTION =
	'This deployment is not serving the daemon inventory API, so the real fleet size is unknown. This is not “zero daemons”.';

export const PROVISIONER_ERROR_TITLE = 'Provisioner daemons unavailable';

export const PROVISIONER_EMPTY_TITLE = 'No provisioner daemons connected';
export const PROVISIONER_EMPTY_DESCRIPTION =
	'The inventory answered successfully and no daemon has registered yet. The supported way to connect one is the CLI card below.';

/** Title for a failed inventory request, distinguishing “not served” from “failed”. */
export function provisionerErrorTitle(error: unknown): string {
	return errorPresentation(error, true).kind === 'unavailable'
		? PROVISIONER_UNAVAILABLE_TITLE
		: PROVISIONER_ERROR_TITLE;
}

/**
 * The three cancel-control states a job row (or the detail page) presents.
 * Terminal jobs show nothing actionable; a non-terminal job is either an
 * armed two-step confirmation or the initial request button. The armed flag
 * is pure UI state — nothing is sent until the confirm stage is clicked.
 */
export type JobCancelControl = 'none' | 'request' | 'confirm';

export function jobCancelControl(
	status: string,
	terminal: ReadonlySet<string>,
	armed: boolean
): JobCancelControl {
	if (terminal.has(status)) return 'none';
	return armed ? 'confirm' : 'request';
}

/** Queue label for one job: pending jobs rank “N of M”, everything else is final. */
export function jobQueueLabel(status: string, position: number, size: number): string {
	if (status !== 'pending') return '—';
	return `${position + 1} of ${size}`;
}

/**
 * Offline daemon-row retention (spec: provisionerd reaper). The server's
 * retention pass reclaims a `provisioners` row that stayed offline past the
 * window and owns no incomplete job; the window is a server-side default the
 * inventory API does not report, so the explanation below is labelled as the
 * default the deployment normally runs. Reclaiming a row frees its
 * (organization, name) pair — a replacement daemon re-registers as a fresh
 * row and is presented as just that, since nothing on the wire distinguishes
 * it from a first registration.
 */
export const DAEMON_RETENTION_WINDOW_DAYS = 7;

export interface DaemonRetentionNotice {
	/** `danger` marks rows the next retention pass is expected to reclaim. */
	severity: 'muted' | 'danger';
	label: string;
}

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * Explain, for one inventory row, how long its offline row survives.
 * Live rows (idle/busy) need no explanation and get `null`; unknown or
 * offline rows get an honest label built from the same liveness clock the
 * server prunes on (`last_seen_at`, falling back to `created_at` for a row
 * whose daemon never connected). Unparseable clocks never fabricate an age.
 */
export function daemonRetentionNotice(
	daemon: Pick<Provisioner, 'status' | 'last_seen_at' | 'created_at'>,
	now: Date = new Date(),
	windowDays: number = DAEMON_RETENTION_WINDOW_DAYS
): DaemonRetentionNotice | null {
	const status = daemon.status ?? null;
	if (status === 'idle' || status === 'busy') return null;
	if (status !== 'offline') {
		// An unknown status is not the offline state the server prunes on:
		// claiming an imminent reclaim would be a fabrication, so the row
		// is only explained as unreadable.
		return { severity: 'muted', label: 'status unknown; retention applies to offline rows' };
	}
	const neverConnected = daemon.last_seen_at == null;
	const clock = neverConnected ? daemon.created_at : daemon.last_seen_at;
	const ageMs =
		typeof clock === 'string' && clock.trim() !== ''
			? now.getTime() - new Date(clock).getTime()
			: Number.NaN;
	if (!Number.isFinite(ageMs)) {
		return { severity: 'muted', label: 'last contact time unknown' };
	}
	const aged = ageMs >= windowDays * DAY_MS;
	const seen = formatRelativeTime(clock, now)?.label ?? 'an unreadable time';
	if (neverConnected) {
		return aged
			? {
					severity: 'danger',
					label: `never connected, registered ${seen} — past the ${windowDays}-day retention window, so its row is reclaimed shortly`,
				}
			: {
					severity: 'muted',
					label: `never connected; its row is reclaimed ${windowDays} days after registration without contact`,
				};
	}
	return aged
		? {
				severity: 'danger',
				label: `offline for ${seen} — past the ${windowDays}-day retention window, so its row is reclaimed shortly unless it reconnects`,
			}
		: {
				severity: 'muted',
				label: `offline for ${seen}; rows are reclaimed after ${windowDays} days without contact`,
			};
}
