/**
 * Hand-maintained wire-schema notes for the ops payloads (never regenerate;
 * the server DTOs in `crates/libredev-types` are the source of truth).
 *
 * `HealthSectionReport.detail` is a serde-flattened free object
 * (`crates/libredev-types/src/health.rs:35`), so `types.gen.ts` keeps the
 * flattened remainder as `Record<string, JsonValue>`. The interfaces below
 * pin the extra keys each DELIVERED section actually emits, per the R5.2-SRV
 * report. The UI renders none of these keys by design: health surfaces are
 * support-ish output and must never echo arbitrary server detail (spec 17
 * section 2.7 redaction posture); these types exist for tests and any future
 * allow-listed rendering.
 */

/**
 * `database` section (`crates/libredev-server/src/health.rs`,
 * `database_section` / `database_failure`). `latency_ms` is null when the
 * pool is unreachable; `threshold_ms` is the median-ping bound (15 ms default).
 */
export interface DatabaseHealthDetail {
	reachable: boolean;
	latency_ms: number | null;
	threshold_ms: number;
}

/**
 * `wireguard` (mesh) section (`health.rs`, `MeshProbe` implementations).
 * Emitted only when a transport probe is wired; the `UnwiredMesh` placeholder
 * self-reports `false` and the section is omitted entirely.
 */
export interface MeshHealthDetail {
	connected_peers: number;
	expected_peers: number;
}

/**
 * `provisioners` section (`crates/libredev-server/src/provisionerd_host/mod.rs`,
 * `provisioners_section`). `registered`/`online` are null when the registry
 * is unreadable; the `daemons` list is present only with rows.
 */
export interface ProvisionersHealthDetail {
	registered: number | null;
	online: number | null;
	daemons?: {
		name: string;
		version: string;
		api_version: string;
		status: string;
		last_seen_at: string;
	}[];
}

/** Union of the detail shapes the delivered server can flatten onto a section. */
export type HealthSectionDetail =
	DatabaseHealthDetail | MeshHealthDetail | ProvisionersHealthDetail;
