#!/usr/bin/env bash
# Structural gate for the baseline migrations (no live DB required).
set -u
cd "$(dirname "$0")"
F=0001_baseline_core.sql
F3=0003_provisionerd.sql
fail() { echo "FAIL: $1"; exit 1; }

[ -f "$F" ] || fail "$F missing"
[ -f "$F3" ] || fail "$F3 missing"
[ -z "$(tail -c1 "$F")" ] || fail "$F does not end with a newline"
grep -qi 'REFERENCES' "$F" && fail 'REFERENCES found: v1 baseline ships no foreign keys'
grep -qiE 'ON DELETE\b|ON UPDATE\b' "$F" && fail 'FK clause found: ON DELETE/ON UPDATE must not appear'
grep -qi 'CREATE TRIGGER' "$F" && fail 'CREATE TRIGGER found: v1 has no triggers'
grep -qEi '^[[:space:]]*deleted[[:space:]]|deleted[[:space:]]+bool' "$F" && fail 'deleted boolean column found: use deleted_at'
grep -q 'DEFAULT gen_random_uuid' "$F" && fail 'gen_random_uuid default found: use DEFAULT uuidv7()'
grep -qEi 'coder|tailnet' "$F" && fail 'forbidden brand token found (coder/tailnet)'
grep -q 'CREATE OR REPLACE FUNCTION uuidv7' "$F" || fail 'uuidv7() function not defined'
fn_line=$(grep -n 'CREATE OR REPLACE FUNCTION uuidv7' "$F" | head -1 | cut -d: -f1)
use_line=$(grep -n 'DEFAULT uuidv7()' "$F" | grep -v ':-' | head -1 | cut -d: -f1)
[ "$fn_line" -lt "$use_line" ] || fail 'uuidv7() must be defined before first use'
grep -c 'DEFAULT uuidv7()' "$F" | grep -qvE '^0$' || fail 'no uuidv7() defaults present'
tables=$(grep -c '^CREATE \(UNLOGGED \)\?TABLE ' "$F")
[ "$tables" -ge 40 ] || fail "expected >=40 tables, found $tables"
awk 'BEGIN{o=0} {for(i=1;i<=length($0);i++){c=substr($0,i,1); if(c=="(")o++; if(c==")")o--}} END{exit (o==0)?0:1}' "$F" \
  || fail 'unbalanced parentheses'
for f in 0001*.sql 0002*.sql; do
  [ -f "$f" ] || continue
  grep -qi 'CREATE \(UNLOGGED \)\?TABLE settings' "$f" && [ "$f" != "$F" ] \
    && fail 'settings table must exist only in 0001'
done
dup=$(comm -12 <(grep -oE 'CREATE (UNLOGGED )?TABLE [a-z_]+' "$F" | awk '{print $NF}' | sort) \
  <(cat 0002*.sql 2>/dev/null | grep -oE 'CREATE (UNLOGGED )?TABLE [a-z_]+' | awk '{print $NF}' | sort))
[ -n "$dup" ] && echo "WARN: tables duplicated in 0002 (owner must drop them there): $(echo "$dup" | tr '\n' ' ')"

[ -z "$(tail -c1 "$F3")" ] || fail "$F3 does not end with a newline"
grep -qi 'REFERENCES' "$F3" && fail 'REFERENCES found in 0003: forward migrations retain the no-FK convention'
grep -qiE 'ON DELETE\b|ON UPDATE\b' "$F3" && fail 'FK clause found in 0003'
grep -qi 'CREATE TRIGGER' "$F3" && fail 'CREATE TRIGGER found in 0003'
grep -qiE 'CREATE[[:space:]]+TABLE[[:space:]]+provisioners\b' "$F3" \
  && fail '0003 must alter the baseline provisioners table, not redefine it'
grep -q 'ALTER TABLE provisioner_jobs' "$F3" || fail '0003 must extend provisioner_jobs'
grep -q 'ALTER TABLE provisioners' "$F3" || fail '0003 must extend provisioners'
grep -q 'PRIMARY KEY (hash, kind)' "$F3" || fail '0003 blob primary key must be (hash, kind)'
for index in provisioner_jobs_queue_seq_key provisioner_jobs_claim provisioner_jobs_lease_reaper provisioners_stale; do
  grep -q "$index" "$F3" || fail "0003 index $index missing"
done
awk 'BEGIN{o=0} {for(i=1;i<=length($0);i++){c=substr($0,i,1); if(c=="(")o++; if(c==")")o--}} END{exit (o==0)?0:1}' "$F3" \
  || fail 'unbalanced parentheses in 0003'

F4=0004_schema_inventory_reconcile.sql
[ -f "$F4" ] || fail "$F4 missing (inventory 36 reconcile)"
[ -z "$(tail -c1 "$F4")" ] || fail "$F4 does not end with a newline"
body4=$(grep -vE '^[[:space:]]*--' "$F4")
echo "$body4" | grep -qiE '(^|[^A-Za-z0-9_])REFERENCES([[:space:]]|$)' \
  && fail 'REFERENCES clause found in 0004: forward migrations retain the no-FK convention'
echo "$body4" | grep -qiE 'ON DELETE\b|ON UPDATE\b' && fail 'FK clause found in 0004'
echo "$body4" | grep -qi 'CREATE TRIGGER' && fail 'CREATE TRIGGER found in 0004'
echo "$body4" | grep -qi 'gen_random_uuid' && fail 'gen_random_uuid default found in 0004'
echo "$body4" | grep -qiE '^[[:space:]]*deleted[[:space:]]|deleted[[:space:]]+bool' \
  && fail 'deleted boolean column found in 0004: use deleted_at'
grep -qiE 'coder|tailnet' "$F4" && fail 'forbidden brand token found in 0004 (coder/tailnet)'
for marker in 'ALTER TABLE edges RENAME TO mesh_node_edges' \
              'audit_resource_types RENAME TO audit_resources' \
              'notification_inbox RENAME TO inbox_notifications' \
              'CREATE UNLOGGED TABLE mesh_coordinators' \
              'CREATE UNLOGGED TABLE mesh_peers' \
              'CREATE UNLOGGED TABLE mesh_subscriptions' \
              'CREATE TABLE ssh_keys' \
              'CREATE TABLE oauth2_clients' \
              'CREATE TABLE workspace_secrets' \
              'CREATE TABLE agent_stats' \
              'CREATE TABLE push_subscriptions' \
              'temporary_failure' 'request_password_reset'; do
  grep -q "$marker" "$F4" || fail "0004 marker missing: $marker"
done
awk 'BEGIN{o=0} {for(i=1;i<=length($0);i++){c=substr($0,i,1); if(c=="(")o++; if(c==")")o--}} END{exit (o==0)?0:1}' "$F4" \
  || fail 'unbalanced parentheses in 0004'

F6=0006_blobs_to_files.sql
[ -f "$F6" ] || fail "$F6 missing (inventory 36 D2 blobs rename)"
[ -z "$(tail -c1 "$F6")" ] || fail "$F6 does not end with a newline"
body6=$(grep -vE '^[[:space:]]*--' "$F6")
echo "$body6" | grep -qiE '(^|[^A-Za-z0-9_])REFERENCES([[:space:]]|$)' \
  && fail 'REFERENCES clause found in 0006: forward migrations retain the no-FK convention'
echo "$body6" | grep -qiE 'ON DELETE\b|ON UPDATE\b' && fail 'FK clause found in 0006'
echo "$body6" | grep -qi 'CREATE TRIGGER' && fail 'CREATE TRIGGER found in 0006'
echo "$body6" | grep -qi 'gen_random_uuid' && fail 'gen_random_uuid default found in 0006'
echo "$body6" | grep -qiE '^[[:space:]]*deleted[[:space:]]|deleted[[:space:]]+bool' \
  && fail 'deleted boolean column found in 0006: use deleted_at'
grep -qiE 'coder|tailnet' "$F6" && fail 'forbidden brand token found in 0006 (coder/tailnet)'
for marker in 'DROP TABLE files' \
              'ALTER TABLE blobs RENAME TO files' \
              'ALTER INDEX blobs_pkey RENAME TO files_pkey' \
              'COMMENT ON COLUMN provisioner_jobs.state_file_id'; do
  grep -q "$marker" "$F6" || fail "0006 marker missing: $marker"
done
awk 'BEGIN{o=0} {for(i=1;i<=length($0);i++){c=substr($0,i,1); if(c=="(")o++; if(c==")")o--}} END{exit (o==0)?0:1}' "$F6" \
  || fail 'unbalanced parentheses in 0006'

F7=0007_notification_shape.sql
[ -f "$F7" ] || fail "$F7 missing (inventory 36 D9 notification shape)"
[ -z "$(tail -c1 "$F7")" ] || fail "$F7 does not end with a newline"
body7=$(grep -vE '^[[:space:]]*--' "$F7")
echo "$body7" | grep -qiE '(^|[^A-Za-z0-9_])REFERENCES([[:space:]]|$)' \
  && fail 'REFERENCES clause found in 0007: forward migrations retain the no-FK convention'
echo "$body7" | grep -qiE 'ON DELETE\b|ON UPDATE\b' && fail 'FK clause found in 0007'
echo "$body7" | grep -qi 'CREATE TRIGGER' && fail 'CREATE TRIGGER found in 0007'
echo "$body7" | grep -qi 'gen_random_uuid' && fail 'gen_random_uuid default found in 0007'
echo "$body7" | grep -qiE '^[[:space:]]*deleted[[:space:]]|deleted[[:space:]]+bool' \
  && fail 'deleted boolean column found in 0007: use deleted_at'
grep -qiE 'coder|tailnet' "$F7" && fail 'forbidden brand token found in 0007 (coder/tailnet)'
for marker in 'ALTER TABLE notification_messages RENAME COLUMN template_id TO notification_template_id' \
              'RENAME COLUMN attempts TO attempt_count' \
              'ADD COLUMN methods text' \
              'notification_templates_name_key' \
              'ALTER TABLE inbox_notifications RENAME COLUMN body TO content'; do
  grep -q "$marker" "$F7" || fail "0007 marker missing: $marker"
done
awk 'BEGIN{o=0} {for(i=1;i<=length($0);i++){c=substr($0,i,1); if(c=="(")o++; if(c==")")o--}} END{exit (o==0)?0:1}' "$F7" \
  || fail 'unbalanced parentheses in 0007'

F8=0008_durable_auth.sql
[ -f "$F8" ] || fail "$F8 missing (spec 35 durable auth cutover)"
[ -z "$(tail -c1 "$F8")" ] || fail "$F8 does not end with a newline"
body8=$(grep -vE '^[[:space:]]*--' "$F8")
echo "$body8" | grep -qiE '(^|[^A-Za-z0-9_])REFERENCES([[:space:]]|$)' \
  && fail 'REFERENCES clause found in 0008: forward migrations retain the no-FK convention'
echo "$body8" | grep -qiE 'ON DELETE\b|ON UPDATE\b' && fail 'FK clause found in 0008'
echo "$body8" | grep -qi 'CREATE TRIGGER' && fail 'CREATE TRIGGER found in 0008'
echo "$body8" | grep -qi 'gen_random_uuid' && fail 'gen_random_uuid default found in 0008'
echo "$body8" | grep -qiE '^[[:space:]]*deleted[[:space:]]|deleted[[:space:]]+bool' \
  && fail 'deleted boolean column found in 0008: use deleted_at'
echo "$body8" | grep -qiE '^[[:space:]]*(BEGIN|COMMIT|ROLLBACK)([[:space:]]|;|$)' \
  && fail 'transaction control found in 0008: the runner wraps each file in one transaction'
grep -qiE 'coder|tailnet' "$F8" && fail 'forbidden brand token found in 0008 (coder/tailnet)'
echo "$body8" | grep -qE "(^|[^A-Za-z0-9_])oat([^A-Za-z0-9_]|$)" \
  && fail 'stale oat token type found in 0008 SQL: the api_keys comment takes the spec 22 registry set'
for marker in "'session', 'pat', 'provisioner', 'oauth_app'" \
              'DROP TYPE api_key_kind' \
              'CREATE TYPE api_key_kind AS ENUM' \
              "CREATE UNIQUE INDEX api_keys_user_name_active" \
              "WHERE kind = 'pat' AND name <> ''" \
              'ADD COLUMN auth_method' \
              'ADD COLUMN amr smallint' \
              'ADD COLUMN absolute_expires_at timestamptz' \
              'ADD COLUMN last_used_ip inet' \
              'ADD COLUMN revoked_at timestamptz' \
              'api_keys_expiry_sweep' \
              'COMMENT ON TABLE api_keys' \
              'COMMENT ON COLUMN api_keys.hashed_secret'; do
  grep -q "$marker" "$F8" || fail "0008 marker missing: $marker"
done
awk 'BEGIN{o=0} {for(i=1;i<=length($0);i++){c=substr($0,i,1); if(c=="(")o++; if(c==")")o--}} END{exit (o==0)?0:1}' "$F8" \
  || fail 'unbalanced parentheses in 0008'

F11=0011_quota_contract.sql
[ -f "$F11" ] || fail "$F11 missing (C04 quota unit contract)"
[ -z "$(tail -c1 "$F11")" ] || fail "$F11 does not end with a newline"
body11=$(grep -vE '^[[:space:]]*--' "$F11")
echo "$body11" | grep -qiE '(^|[^A-Za-z0-9_])REFERENCES([[:space:]]|$)' \
  && fail 'REFERENCES clause found in 0011: forward migrations retain the no-FK convention'
echo "$body11" | grep -qiE 'ON DELETE\b|ON UPDATE\b' && fail 'FK clause found in 0011'
echo "$body11" | grep -qi 'CREATE TRIGGER' && fail 'CREATE TRIGGER found in 0011'
echo "$body11" | grep -qi 'gen_random_uuid' && fail 'gen_random_uuid default found in 0011'
echo "$body11" | grep -qiE '^[[:space:]]*(BEGIN|COMMIT|ROLLBACK)([[:space:]]|;|$)' \
  && fail 'transaction control found in 0011: the runner wraps each file in one transaction'
grep -qiE 'coder|tailnet' "$F11" && fail 'forbidden brand token found in 0011 (coder/tailnet)'
# Identity contract: the migration must not rename, retype, or rescale data.
echo "$body11" | grep -qiE 'RENAME|ALTER COLUMN|SET DEFAULT|UPDATE ' \
  && fail 'value- or name-changing statement found in 0011: the quota contract is an identity migration'
for marker in 'ADD CONSTRAINT workspace_builds_daily_cost_ms CHECK (daily_cost_ms >= 0)' \
              'ADD CONSTRAINT workspace_resources_daily_cost_ms CHECK (daily_cost_ms >= 0)' \
              'ADD CONSTRAINT quota_policies_allowance_ms CHECK (allowance_ms >= 0)' \
              'ADD CONSTRAINT quota_policies_consumed_ms CHECK (consumed_ms >= 0)' \
              'ADD CONSTRAINT quota_policies_fence_version CHECK (fence_version >= 0)' \
              'ADD CONSTRAINT usage_rollups_active_ms CHECK (active_ms >= 0)' \
              'ADD CONSTRAINT usage_rollups_ping_count CHECK (ping_count >= 0)' \
              'COMMENT ON COLUMN groups.quota_allowance_ms' \
              'COMMENT ON COLUMN quota_policies.allowance_ms' \
              'COMMENT ON COLUMN quota_policies.consumed_ms' \
              'COMMENT ON COLUMN usage_rollups.active_ms' \
              'COMMENT ON COLUMN workspace_builds.daily_cost_ms' \
              'COMMENT ON COLUMN workspace_resources.daily_cost_ms' \
              'CREATE INDEX IF NOT EXISTS quota_policies_org'; do
  grep -q "$marker" "$F11" || fail "0011 marker missing: $marker"
done
awk 'BEGIN{o=0} {for(i=1;i<=length($0);i++){c=substr($0,i,1); if(c=="(")o++; if(c==")")o--}} END{exit (o==0)?0:1}' "$F11" \
  || fail 'unbalanced parentheses in 0011'

F14=0014_ha_realtime.sql
[ -f "$F14" ] || fail "$F14 missing (spec 21 HA coordination columns)"
[ -z "$(tail -c1 "$F14")" ] || fail "$F14 does not end with a newline"
body14=$(grep -vE '^[[:space:]]*--' "$F14")
echo "$body14" | grep -qiE '(^|[^A-Za-z0-9_])REFERENCES([[:space:]]|$)' \
  && fail 'REFERENCES clause found in 0014: forward migrations retain the no-FK convention'
echo "$body14" | grep -qiE 'ON DELETE\b|ON UPDATE\b' && fail 'FK clause found in 0014'
echo "$body14" | grep -qi 'CREATE TRIGGER' && fail 'CREATE TRIGGER found in 0014'
echo "$body14" | grep -qi 'gen_random_uuid' && fail 'gen_random_uuid default found in 0014'
echo "$body14" | grep -qiE '^[[:space:]]*deleted[[:space:]]|deleted[[:space:]]+bool' \
  && fail 'deleted boolean column found in 0014: use deleted_at'
echo "$body14" | grep -qiE '^[[:space:]]*(BEGIN|COMMIT|ROLLBACK)([[:space:]]|;|$)' \
  && fail 'transaction control found in 0014: the runner wraps each file in one transaction'
grep -qiE 'coder|tailnet' "$F14" && fail 'forbidden brand token found in 0014 (coder/tailnet)'
# Additivity contract: the coordination columns must not rename or rewrite.
echo "$body14" | grep -qiE 'RENAME|DROP COLUMN|UPDATE ' \
  && fail 'non-additive statement found in 0014: HA coordination columns are additive-only'
for marker in 'ALTER TABLE nodes' \
              'ADD COLUMN is_replica boolean NOT NULL DEFAULT false' \
              'CREATE INDEX nodes_replica_live_idx' \
              'WHERE is_replica AND deleted_at IS NULL' \
              'ALTER TABLE workspace_agents' \
              'ADD COLUMN last_connected_replica_id uuid' \
              'CREATE INDEX workspace_agents_last_connected_replica_idx'; do
  grep -q "$marker" "$F14" || fail "0014 marker missing: $marker"
done
awk 'BEGIN{o=0} {for(i=1;i<=length($0);i++){c=substr($0,i,1); if(c=="(")o++; if(c==")")o--}} END{exit (o==0)?0:1}' "$F14" \
  || fail 'unbalanced parentheses in 0014'
echo "OK: $F, $F3, $F4, $F6, $F7, $F8, $F11, and $F14 pass structural checks ($tables baseline tables)"
