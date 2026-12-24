-- 0045: SCIM 2.0 user-provisioning links.
--
-- The SCIM directory maps the identity provider's `externalId` onto the
-- existing `users` rows; it is not a parallel identity model. The link row
-- is the durable half of SCIM idempotency: repeated POSTs with the same
-- externalId resolve to the same user, and re-provisioning after
-- deprovisioning (suspension) reactivates instead of conflicting.
--
-- No foreign keys (v1 rule): the join to `users` is app-enforced, and
-- links outlive suspension because the platform never hard-deletes users.

CREATE TABLE scim_user_links (
  user_id     uuid PRIMARY KEY,
  external_id text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT scim_user_links_external_id_min_len CHECK (length(external_id) BETWEEN 1 AND 512)
);

COMMENT ON TABLE scim_user_links IS
  'SCIM externalId -> users.id mapping for header-authenticated provisioning. One directory per deployment, so externalId is globally unique.';
COMMENT ON COLUMN scim_user_links.external_id IS
  'Identity-provider side identifier. Comparison is exact (RFC 7644 externalId is a plain string).';

CREATE UNIQUE INDEX scim_user_links_external_id_key ON scim_user_links (external_id);
