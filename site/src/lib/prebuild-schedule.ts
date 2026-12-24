export interface PrebuildScheduleTimezoneStatus {
	/** The stored value, with the legacy empty value shown as its UTC default. */
	storedTimezone: string;
	/** Null whenever the zone is invalid or the pool is not schedulable. */
	effectiveTimezone: string | null;
	invalid: boolean;
	degraded: boolean;
	message: string;
}

/**
 * Describe the timezone a prebuild pool actually uses without adding fields to
 * the wire DTO. The server remains authoritative for IANA validation; Intl is
 * used here to recognize legacy corrupt rows that predate write validation.
 * A validation_failed pool is never described as having an effective zone,
 * even when its other validation failure is unrelated to the timezone.
 */
export function prebuildScheduleTimezoneStatus(
	timezone: string | null | undefined,
	poolStatus?: string
): PrebuildScheduleTimezoneStatus {
	// Only an actually empty legacy value defaults to UTC. Trimming here would
	// hide corrupt stored values such as ` Europe/Amsterdam ` from the UI.
	const storedTimezone = timezone == null || timezone === '' ? 'UTC' : timezone;
	let resolvedTimezone: string | null = null;
	// Intl also accepts numeric offsets such as `+02:00`; those are not IANA
	// names and must remain invalid at this display boundary too.
	if (/^[A-Za-z]/.test(storedTimezone) && !storedTimezone.includes(':')) {
		try {
			const canonicalTimezone = new Intl.DateTimeFormat('en-US', {
				timeZone: storedTimezone,
			}).resolvedOptions().timeZone;
			// Keep the stored IANA spelling: it is the zone the server evaluates,
			// while Intl's canonical alias may name a different display zone.
			resolvedTimezone = canonicalTimezone ? storedTimezone : null;
		} catch {
			// Invalid stored zones are rendered as degraded below, never as UTC.
		}
	}

	const invalid = resolvedTimezone === null;
	const validationFailed = poolStatus === 'validation_failed';
	const degraded = invalid || validationFailed;
	const effectiveTimezone = degraded ? null : resolvedTimezone;
	let message: string;
	if (invalid) {
		message = `Invalid stored timezone "${storedTimezone}"; scheduling is degraded (no UTC fallback).`;
	} else if (validationFailed) {
		message = `Stored timezone "${storedTimezone}"; scheduling is degraded because the pool is validation-failed.`;
	} else {
		message = `Effective timezone: ${resolvedTimezone}.`;
	}

	return { storedTimezone, effectiveTimezone, invalid, degraded, message };
}
