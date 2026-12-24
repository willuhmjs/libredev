-- 0048_app_token_ha.sql - seed the app-token signing-key epoch.
--
-- App grants and single-use sign-in handoffs use a purpose-separated key
-- derivation from the deployment root and coordination_state('app_keys').
-- Seeding the row here makes the first bump_coordination_state('app_keys', ...)
-- advance from 1 to 2 even when replicas start or rotate concurrently. The
-- existing token_replay_state (namespace, jti) ledger needs no schema change;
-- app sign-in uses its own app-signin namespace.
--
-- Down (forward-only runner; for a manual revert):
--   DELETE FROM coordination_state WHERE key = 'app_keys';

INSERT INTO coordination_state (key)
VALUES ('app_keys')
ON CONFLICT (key) DO NOTHING;
