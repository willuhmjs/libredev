-- 0039: Self-hosted workspace proxies.
--
-- A workspace proxy is a relay/coordinate edge an operator deploys in their
-- own region. The control plane owns the inventory, the credential, and the
-- region visibility: one row per proxy carries its one-time-minted
-- `ldv_px_` credential exactly like provisioner keys carry `ldv_pr_`
-- credentials (0001 decision F2, 0026): the public id12 segment selects the
-- row and proves nothing, and the secret exists only as the canonical
-- peppered-HMAC bytes in hashed_secret (spec 35 section 3.1 layout).
--
-- Revocation is deletion: DELETE /workspaceproxies/{id} removes the row,
-- so registration, heartbeat, and every relay admission backed by the
-- credential fail closed on the next request — there is no stale state to
-- expire. Deregistration is the graceful sibling of deletion: the daemon or
-- operator marks the proxy deregistered, its region leaves the published
-- relay map immediately, and the row (and credential) survives so a restart
-- of the same daemon re-registers with the same identity.
--
-- Liveness is read-time, not a sweeper column: a proxy is live while it is
-- registered, not deregistered, and `last_heartbeat_at` is within
-- `heartbeat_ttl_seconds` of now. Region failover therefore requires no
-- write: a proxy that stops heartbeating drops out of the relay map when
-- its TTL lapses and returns only when it registers again.
--
-- Forward-only (like the other forward migrations): down-to-zero refuses
-- rows of this schema, it never reverts them silently.

CREATE TABLE workspace_proxies (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    name text NOT NULL,
    display_name text NOT NULL DEFAULT '',
    icon text NOT NULL DEFAULT '',
    token_id text NOT NULL,
    hashed_secret bytea NOT NULL,
    region_id integer NOT NULL,
    wildcard_hostname text NOT NULL DEFAULT '',
    endpoint_host text NOT NULL DEFAULT '',
    wss_path text NOT NULL DEFAULT '/api/v1/relay/ws',
    stun_port integer NOT NULL DEFAULT 0,
    heartbeat_ttl_seconds integer NOT NULL DEFAULT 120,
    version text NOT NULL DEFAULT '',
    registered_at timestamptz NULL,
    last_heartbeat_at timestamptz NULL,
    deregistered_at timestamptz NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NULL,
    CONSTRAINT workspace_proxies_name_shape CHECK (
        length(name) BETWEEN 1 AND 64
        AND name ~ '^[0-9A-Za-z]([0-9A-Za-z._-]*[0-9A-Za-z])?$'
    ),
    CONSTRAINT workspace_proxies_token_id_shape CHECK (
        length(token_id) = 12 AND token_id ~ '^[0-9A-Za-z]+$'
    ),
    -- Region 0 means "no relay" in the mesh wire vocabulary and region 1 is
    -- the embedded control-plane region by convention, so proxy regions
    -- start at 2.
    CONSTRAINT workspace_proxies_region_range CHECK (region_id >= 2),
    CONSTRAINT workspace_proxies_ttl_range CHECK (
        heartbeat_ttl_seconds BETWEEN 10 AND 3600
    ),
    CONSTRAINT workspace_proxies_stun_range CHECK (stun_port BETWEEN 0 AND 65535),
    CONSTRAINT workspace_proxies_wss_path_shape CHECK (wss_path LIKE '/%')
);

COMMENT ON TABLE workspace_proxies IS
  'Self-hosted workspace proxy inventory: one row per proxy with its scoped ldv_px_ credential, advertised relay region, and heartbeat state. Revocation is deletion; deregistration is reversible and drops the region from the published relay map.';
COMMENT ON COLUMN workspace_proxies.token_id IS
  'Public id12 segment of the proxy''s ldv_px_ token (0026 convention); selects the row, proves nothing. The secret itself only ever exists as the hashed_secret HMAC.';
COMMENT ON COLUMN workspace_proxies.hashed_secret IS
  'Canonical peppered-HMAC bytes (sequence(4BE) || HMAC-SHA256, spec 35 section 3.1) of the proxy token secret; never returned by any API surface.';
COMMENT ON COLUMN workspace_proxies.region_id IS
  'Mesh relay region id advertised for this proxy (>= 2: 0 is "no relay", 1 is the embedded region). Unique across proxies; the relay-map composition still dedupes defensively against a deployment that re-points relay.region_id onto a proxy id.';
COMMENT ON COLUMN workspace_proxies.endpoint_host IS
  'Bare hostname (no scheme, no port) the mesh dials for this proxy''s relay WebSocket; set at registration, empty until the proxy has ever registered.';
COMMENT ON COLUMN workspace_proxies.wss_path IS
  'Relay WebSocket path served on endpoint_host; defaults to the spec-08 data-plane path.';
COMMENT ON COLUMN workspace_proxies.heartbeat_ttl_seconds IS
  'Liveness budget: the proxy is live while last_heartbeat_at is within this many seconds of now. Region failover is read-time — a lapsed TTL removes the region from the relay map without any write.';
COMMENT ON COLUMN workspace_proxies.deregistered_at IS
  'Graceful-mark timestamp. Non-null means the region is withheld from the relay map and heartbeats must stop, but the row and credential survive so a re-registration clears it.';

-- Names are deployment-unique, case-insensitively (they are CLI selectors and
-- audit targets).
CREATE UNIQUE INDEX workspace_proxies_name_lower_idx
    ON workspace_proxies (lower(name));
-- The daemon plane resolves a presented credential by its public id segment.
CREATE UNIQUE INDEX workspace_proxies_token_id_idx
    ON workspace_proxies (token_id);
-- One relay region per live region id; region ids are never shared.
CREATE UNIQUE INDEX workspace_proxies_region_id_idx
    ON workspace_proxies (region_id);
-- Liveness reads (relay-map composition, status reporting) are heartbeat-time
-- scans over the registered subset.
CREATE INDEX workspace_proxies_heartbeat_idx
    ON workspace_proxies (last_heartbeat_at)
    WHERE registered_at IS NOT NULL;
