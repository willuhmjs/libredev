-- 0050_coder_agents.sql - durable coder-agents vertical schema
--
-- Forward-only migration. IDs are server-assigned UUIDv7 values, timestamps
-- are timestamptz, durations are bigint milliseconds, and mutable resources
-- use deleted_at rather than a boolean. There are deliberately no foreign
-- keys or triggers: the store enforces cross-row organization and ownership
-- predicates in transactions.
--
-- Credential and attachment columns contain ciphertext plus a key version,
-- never plaintext secret values. OAuth state and token rows follow the same
-- rule for PKCE verifiers, access tokens, and refresh tokens.

CREATE TABLE coder_chats (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  owner_id        uuid NOT NULL,
  workspace_id    uuid,
  title           text NOT NULL,
  provider_id     uuid NOT NULL,
  model_id        text NOT NULL,
  status          text NOT NULL DEFAULT 'active'
                  CHECK (status IN ('active', 'archived')),
  revision        bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  user_acl        jsonb NOT NULL DEFAULT '{}',
  group_acl       jsonb NOT NULL DEFAULT '{}',
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  deleted_at      timestamptz,
  CONSTRAINT coder_chats_user_acl_object CHECK (jsonb_typeof(user_acl) = 'object'),
  CONSTRAINT coder_chats_group_acl_object CHECK (jsonb_typeof(group_acl) = 'object')
);

CREATE INDEX coder_chats_org_live ON coder_chats (organization_id, created_at)
  WHERE deleted_at IS NULL;
CREATE INDEX coder_chats_owner_live ON coder_chats (owner_id)
  WHERE deleted_at IS NULL;
CREATE INDEX coder_chats_workspace_live ON coder_chats (workspace_id)
  WHERE deleted_at IS NULL AND workspace_id IS NOT NULL;

CREATE TABLE coder_chat_messages (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  chat_id         uuid NOT NULL,
  message_number  bigint NOT NULL CHECK (message_number > 0),
  role            text NOT NULL
                  CHECK (role IN ('user', 'assistant', 'system', 'tool')),
  content         text NOT NULL,
  attachment_ids  uuid[] NOT NULL DEFAULT '{}',
  skill_ids       uuid[] NOT NULL DEFAULT '{}',
  run_id          uuid,
  revision        bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  deleted_at      timestamptz
);

CREATE UNIQUE INDEX coder_chat_messages_number_live
  ON coder_chat_messages (chat_id, message_number) WHERE deleted_at IS NULL;
CREATE INDEX coder_chat_messages_chat_live
  ON coder_chat_messages (chat_id, message_number) WHERE deleted_at IS NULL;
CREATE INDEX coder_chat_messages_run_live
  ON coder_chat_messages (run_id) WHERE deleted_at IS NULL AND run_id IS NOT NULL;

CREATE TABLE coder_chat_runs (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  chat_id         uuid NOT NULL,
  message_id      uuid NOT NULL,
  status          text NOT NULL DEFAULT 'queued'
                  CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'canceled')),
  provider_id     uuid NOT NULL,
  model_id        text NOT NULL,
  idempotency_key text NOT NULL,
  attempts        integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  lease_owner     text,
  lease_token_ciphertext bytea,
  lease_key_version integer CHECK (lease_key_version IS NULL OR lease_key_version > 0),
  lease_expires_at timestamptz,
  error_code      text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  started_at      timestamptz,
  completed_at    timestamptz,
  updated_at      timestamptz NOT NULL DEFAULT now(),
  deleted_at      timestamptz,
  CONSTRAINT coder_chat_runs_lease_ciphertext_pair CHECK (
    (lease_token_ciphertext IS NULL AND lease_key_version IS NULL)
    OR (lease_token_ciphertext IS NOT NULL AND lease_key_version IS NOT NULL
        AND lease_key_version > 0)
  )
);

-- The partial unique index is the final database guard. The store also locks
-- the parent chat before inserting so the normal path returns a clean conflict.
CREATE UNIQUE INDEX coder_chat_runs_one_active
  ON coder_chat_runs (chat_id)
  WHERE deleted_at IS NULL AND status IN ('queued', 'running');
CREATE UNIQUE INDEX coder_chat_runs_idempotency_live
  ON coder_chat_runs (chat_id, idempotency_key) WHERE deleted_at IS NULL;
CREATE INDEX coder_chat_runs_chat_live
  ON coder_chat_runs (chat_id, created_at) WHERE deleted_at IS NULL;
CREATE INDEX coder_chat_runs_message_live
  ON coder_chat_runs (message_id) WHERE deleted_at IS NULL;

CREATE TABLE coder_chat_events (
  id            uuid PRIMARY KEY DEFAULT uuidv7(),
  chat_id       uuid NOT NULL,
  event_number  bigint NOT NULL CHECK (event_number > 0),
  message_id    uuid,
  run_id        uuid,
  kind          text NOT NULL
                CHECK (kind IN ('message', 'delta', 'tool_call', 'tool_result', 'status', 'error', 'done')),
  payload       jsonb NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  deleted_at    timestamptz
);

CREATE UNIQUE INDEX coder_chat_events_number_live
  ON coder_chat_events (chat_id, event_number) WHERE deleted_at IS NULL;
CREATE INDEX coder_chat_events_replay_live
  ON coder_chat_events (chat_id, event_number) WHERE deleted_at IS NULL;
CREATE INDEX coder_chat_events_message_live
  ON coder_chat_events (message_id) WHERE deleted_at IS NULL AND message_id IS NOT NULL;
CREATE INDEX coder_chat_events_run_live
  ON coder_chat_events (run_id) WHERE deleted_at IS NULL AND run_id IS NOT NULL;

CREATE TABLE coder_attachments (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  chat_id         uuid NOT NULL,
  organization_id uuid NOT NULL,
  owner_id        uuid NOT NULL,
  filename        text NOT NULL,
  media_type      text NOT NULL,
  sha256          text NOT NULL CHECK (length(sha256) = 64),
  size_bytes      bigint NOT NULL CHECK (size_bytes >= 0),
  ciphertext      bytea NOT NULL,
  key_version     integer NOT NULL CHECK (key_version > 0),
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  deleted_at      timestamptz
);

-- Duplicate detection is scoped to one chat and owner, never across tenants.
CREATE UNIQUE INDEX coder_attachments_content_live
  ON coder_attachments (chat_id, owner_id, sha256) WHERE deleted_at IS NULL;
CREATE INDEX coder_attachments_chat_live
  ON coder_attachments (chat_id, created_at) WHERE deleted_at IS NULL;
CREATE INDEX coder_attachments_org_live
  ON coder_attachments (organization_id, owner_id) WHERE deleted_at IS NULL;

CREATE TABLE ai_providers (
  id               uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id  uuid NOT NULL,
  owner_id         uuid NOT NULL,
  name             text NOT NULL,
  provider_type    text NOT NULL
                   CHECK (provider_type IN ('openai_compatible', 'anthropic')),
  base_url         text NOT NULL,
  enabled          boolean NOT NULL DEFAULT true,
  model_allowlist  text[] NOT NULL DEFAULT '{}',
  revision         bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  user_acl         jsonb NOT NULL DEFAULT '{}',
  group_acl        jsonb NOT NULL DEFAULT '{}',
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  deleted_at       timestamptz,
  CONSTRAINT ai_providers_user_acl_object CHECK (jsonb_typeof(user_acl) = 'object'),
  CONSTRAINT ai_providers_group_acl_object CHECK (jsonb_typeof(group_acl) = 'object')
);

CREATE UNIQUE INDEX ai_providers_name_live
  ON ai_providers (organization_id, lower(name)) WHERE deleted_at IS NULL;
CREATE INDEX ai_providers_org_live
  ON ai_providers (organization_id, created_at) WHERE deleted_at IS NULL;

CREATE TABLE ai_provider_credentials (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  provider_id  uuid NOT NULL,
  kind         text NOT NULL CHECK (kind IN ('api_key', 'static_headers')),
  label        text NOT NULL,
  ciphertext   bytea NOT NULL,
  key_version  integer NOT NULL CHECK (key_version > 0),
  revision     bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  rotated_at   timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  deleted_at   timestamptz
);

CREATE INDEX ai_provider_credentials_provider_live
  ON ai_provider_credentials (provider_id, created_at) WHERE deleted_at IS NULL;

CREATE TABLE user_ai_provider_credentials (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id      uuid NOT NULL,
  provider_id  uuid NOT NULL,
  kind         text NOT NULL CHECK (kind IN ('api_key', 'static_headers')),
  label        text NOT NULL DEFAULT '',
  ciphertext   bytea NOT NULL,
  key_version  integer NOT NULL CHECK (key_version > 0),
  revision     bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  rotated_at   timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  deleted_at   timestamptz
);

CREATE UNIQUE INDEX user_ai_provider_credentials_user_provider_live
  ON user_ai_provider_credentials (user_id, provider_id) WHERE deleted_at IS NULL;
CREATE INDEX user_ai_provider_credentials_provider_live
  ON user_ai_provider_credentials (provider_id, user_id) WHERE deleted_at IS NULL;

CREATE TABLE mcp_servers (
  id               uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id  uuid NOT NULL,
  owner_id         uuid NOT NULL,
  name             text NOT NULL,
  url              text NOT NULL,
  transport        text NOT NULL DEFAULT 'streamable_http'
                   CHECK (transport IN ('streamable_http')),
  enabled          boolean NOT NULL DEFAULT true,
  timeout_ms       bigint NOT NULL DEFAULT 30000 CHECK (timeout_ms > 0),
  revision         bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  user_acl         jsonb NOT NULL DEFAULT '{}',
  group_acl        jsonb NOT NULL DEFAULT '{}',
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  deleted_at       timestamptz,
  CONSTRAINT mcp_servers_user_acl_object CHECK (jsonb_typeof(user_acl) = 'object'),
  CONSTRAINT mcp_servers_group_acl_object CHECK (jsonb_typeof(group_acl) = 'object')
);

CREATE UNIQUE INDEX mcp_servers_name_live
  ON mcp_servers (organization_id, lower(name)) WHERE deleted_at IS NULL;
CREATE INDEX mcp_servers_org_live
  ON mcp_servers (organization_id, created_at) WHERE deleted_at IS NULL;

CREATE TABLE mcp_credentials (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  server_id    uuid NOT NULL,
  kind         text NOT NULL DEFAULT 'static_headers'
               CHECK (kind IN ('static_headers')),
  label        text NOT NULL,
  ciphertext   bytea NOT NULL,
  key_version  integer NOT NULL CHECK (key_version > 0),
  revision     bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  rotated_at   timestamptz,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  deleted_at   timestamptz
);

CREATE INDEX mcp_credentials_server_live
  ON mcp_credentials (server_id, created_at) WHERE deleted_at IS NULL;

CREATE TABLE mcp_oauth_states (
  id                       uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id                  uuid NOT NULL,
  server_id                uuid NOT NULL,
  state_hash               text NOT NULL,
  pkce_verifier_ciphertext bytea NOT NULL,
  pkce_key_version         integer NOT NULL CHECK (pkce_key_version > 0),
  redirect_uri             text NOT NULL,
  expires_at               timestamptz NOT NULL,
  consumed_at              timestamptz,
  created_at               timestamptz NOT NULL DEFAULT now(),
  updated_at               timestamptz NOT NULL DEFAULT now(),
  deleted_at               timestamptz
);

CREATE UNIQUE INDEX mcp_oauth_states_single_use_live
  ON mcp_oauth_states (user_id, server_id, state_hash) WHERE deleted_at IS NULL;
CREATE INDEX mcp_oauth_states_expiry_live
  ON mcp_oauth_states (expires_at) WHERE deleted_at IS NULL AND consumed_at IS NULL;

CREATE TABLE mcp_oauth_tokens (
  id                       uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id                  uuid NOT NULL,
  server_id                uuid NOT NULL,
  access_token_ciphertext  bytea NOT NULL,
  access_key_version       integer NOT NULL CHECK (access_key_version > 0),
  refresh_token_ciphertext bytea,
  refresh_key_version      integer CHECK (refresh_key_version IS NULL OR refresh_key_version > 0),
  expires_at               timestamptz,
  created_at               timestamptz NOT NULL DEFAULT now(),
  updated_at               timestamptz NOT NULL DEFAULT now(),
  deleted_at               timestamptz,
  CONSTRAINT mcp_oauth_tokens_refresh_ciphertext_pair CHECK (
    (refresh_token_ciphertext IS NULL AND refresh_key_version IS NULL)
    OR (refresh_token_ciphertext IS NOT NULL AND refresh_key_version IS NOT NULL
        AND refresh_key_version > 0)
  )
);

CREATE UNIQUE INDEX mcp_oauth_tokens_user_server_live
  ON mcp_oauth_tokens (user_id, server_id) WHERE deleted_at IS NULL;
CREATE INDEX mcp_oauth_tokens_server_live
  ON mcp_oauth_tokens (server_id, user_id) WHERE deleted_at IS NULL;

CREATE TABLE user_skills (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  user_id     uuid NOT NULL,
  name        text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
  description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 2048),
  content     text NOT NULL CHECK (char_length(content) <= 65536),
  revision    bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  deleted_at  timestamptz
);

CREATE UNIQUE INDEX user_skills_name_live
  ON user_skills (user_id, lower(name)) WHERE deleted_at IS NULL;
CREATE INDEX user_skills_user_live
  ON user_skills (user_id, created_at) WHERE deleted_at IS NULL;

CREATE TABLE organization_skills (
  id              uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  owner_id        uuid NOT NULL,
  name            text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
  description     text NOT NULL DEFAULT '' CHECK (char_length(description) <= 2048),
  content         text NOT NULL CHECK (char_length(content) <= 65536),
  revision        bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  user_acl        jsonb NOT NULL DEFAULT '{}',
  group_acl       jsonb NOT NULL DEFAULT '{}',
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now(),
  deleted_at      timestamptz,
  CONSTRAINT organization_skills_user_acl_object CHECK (jsonb_typeof(user_acl) = 'object'),
  CONSTRAINT organization_skills_group_acl_object CHECK (jsonb_typeof(group_acl) = 'object')
);

CREATE UNIQUE INDEX organization_skills_name_live
  ON organization_skills (organization_id, lower(name)) WHERE deleted_at IS NULL;
CREATE INDEX organization_skills_org_live
  ON organization_skills (organization_id, created_at) WHERE deleted_at IS NULL;

CREATE TABLE organization_skill_settings (
  organization_id    uuid PRIMARY KEY,
  enabled_skill_ids  uuid[] NOT NULL DEFAULT '{}',
  default_instructions text NOT NULL DEFAULT ''
                       CHECK (char_length(default_instructions) <= 65536),
  revision           bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  deleted_at         timestamptz
);

CREATE TABLE user_skill_preferences (
  user_id            uuid NOT NULL,
  organization_id    uuid NOT NULL,
  enabled_skill_ids  uuid[] NOT NULL DEFAULT '{}',
  instructions       text NOT NULL DEFAULT ''
                     CHECK (char_length(instructions) <= 65536),
  revision           bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  deleted_at         timestamptz,
  PRIMARY KEY (user_id, organization_id)
);

CREATE INDEX user_skill_preferences_org_live
  ON user_skill_preferences (organization_id, user_id) WHERE deleted_at IS NULL;
