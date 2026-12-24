-- Migration 0027: RFC 8628 device-authorization sessions for external Git
-- provider linking.
--
-- One row per begin() of the device flow, bound to the (user, provider) pair
-- that started it. Only the SHA-256 digest of the provider's device_code is
-- stored: the polling credential itself never rests in the database. Rows are
-- short-lived (a begin replaces the lane's previous pending attempt, and the
-- store sweeps expired rows), and `status` is a compare-and-set gate that
-- makes exchange one-time. Provider configuration remains deployment
-- configuration; like the sibling tables, no foreign keys are used.

CREATE TABLE IF NOT EXISTS external_auth_device_flows (
    id                uuid PRIMARY KEY DEFAULT uuidv7(),
    user_id           uuid NOT NULL,
    provider_id       text NOT NULL,
    -- SHA-256 digest of the provider's device_code (the exchange lookup key).
    device_code_hash  bytea NOT NULL,
    -- Sanitized local return path captured at begin, replayed on success.
    return_path       text NOT NULL,
    status            text NOT NULL DEFAULT 'pending',
    -- Minimum seconds between provider polls (RFC 8628 section 3.2; a
    -- `slow_down` response raises this by 5 for this and later polls).
    interval_seconds  integer NOT NULL,
    expires_at        timestamptz NOT NULL,
    next_poll_at      timestamptz NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT external_auth_device_flows_code_len CHECK (
        octet_length(device_code_hash) = 32
    ),
    CONSTRAINT external_auth_device_flows_status CHECK (
        status IN ('pending', 'linked', 'expired', 'denied')
    ),
    CONSTRAINT external_auth_device_flows_interval CHECK (
        interval_seconds BETWEEN 1 AND 300
    ),
    CONSTRAINT external_auth_device_flows_expiry CHECK (expires_at > created_at)
);

-- Exchange looks a flow up by digest; unique so a replayed code can never
-- match two sessions.
CREATE UNIQUE INDEX IF NOT EXISTS external_auth_device_flows_code_idx
    ON external_auth_device_flows (device_code_hash);

-- begin() replaces the lane's previous pending attempt and sweeps expiry.
CREATE INDEX IF NOT EXISTS external_auth_device_flows_lane_idx
    ON external_auth_device_flows (user_id, provider_id, status, expires_at);
