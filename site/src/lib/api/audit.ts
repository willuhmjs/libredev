import { list } from './list';
import type { AuditLog, Page } from './types.gen';

export interface AuditLogFilter {
	q?: string;
	after?: string;
}

export function getAuditLogs(filter: AuditLogFilter = {}): Promise<Page<AuditLog>> {
	return list<AuditLog>('/audit/logs', {
		q: filter.q,
		after: filter.after,
		limit: 50,
	});
}
