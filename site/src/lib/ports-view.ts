import type { ListeningPortsReport } from './api/ports';
import type { StreamStatus } from './api/stream';

export type PortsViewState = 'loading' | 'forbidden' | 'error' | 'no-data' | 'empty' | 'ports';

export interface PortsViewInput {
	data: ListeningPortsReport | undefined;
	pending: boolean;
	forbidden: boolean;
	failure: string | null;
}

/** Keep the UI's empty/no-data/error distinctions explicit and testable. */
export function portsViewState(input: PortsViewInput): PortsViewState {
	if (input.pending) return 'loading';
	if (input.forbidden) return 'forbidden';
	if (input.failure) return 'error';
	const ports = input.data?.ports ?? [];
	if (ports.length === 0 && (input.data === undefined || input.data.collected_at === null)) {
		return 'no-data';
	}
	return ports.length === 0 ? 'empty' : 'ports';
}

/** Honest transport label shown beside the agent's last collected timestamp. */
export function portsStreamLabel(status: StreamStatus): string {
	switch (status) {
		case 'live':
			return 'Live updates';
		case 'reconnecting':
			return 'Reconnecting · polling fallback';
		case 'polling':
			return 'Polling fallback';
		case 'idle':
			return 'Connecting…';
	}
}
