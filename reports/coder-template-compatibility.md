# Coder template compatibility contract

## Decision

The importer uses an **explicit archive transformation**, not `coder/coder` mirror aliases and not implicit provider impersonation. The bundled provider continues to serve only `libredev/libredev` under the OpenTofu and Terraform registry hostnames and exposes only `libredev_*` schemas. A template sent directly to OpenTofu with `coder_*` types is therefore unknown; the Coder importer must transform it before upload.

The captured bundle is read-only. Transformation happens in memory before `/api/v1/files` is called. No template is silently rewritten outside this contract.

## Reviewed type mapping

| Coder source type | Uploaded target type |
| --- | --- |
| `coder_agent` | `libredev_agent` |
| `coder_agent_instance` | `libredev_agent_instance` |
| `coder_app` | `libredev_app` |
| `coder_metadata` | `libredev_metadata` |
| `coder_devcontainer` | `libredev_devcontainer` |
| `coder_script` | `libredev_script` |
| `coder_env` | `libredev_env` |
| `coder_workspace` | `libredev_workspace` |
| `coder_workspace_owner` | `libredev_workspace_owner` |
| `coder_provisioner` | `libredev_provisioner` |
| `coder_parameter` | `libredev_parameter` |
| `coder_workspace_tags` | `libredev_workspace_tags` |
| `coder_script_order` | `libredev_script_order` |

Existing `libredev_*` declarations use the same target schemas. Third-party provider types are left alone. `provider "coder"`, the `coder` required-provider local name, and the exact source `coder/coder` become `libredev`, `libredev`, and `libredev/libredev`, respectively. Resource/data labels, direct traversals, `data.<type>` traversals, template interpolations, and script-order selector strings are rewritten together so references remain consistent.

## Deterministic source transformation

Both `.tf` and `.tf.json` are parsed and checked. The transformation also:

- maps literal agent OS `darwin` to target OS `macos` and numeric agent script timeouts to duration strings such as `180s`;
- maps parameter forms `tag-select`/`tag_select` to `tagselect` and `multi-select`/`multi_select` to `multiselect`;
- string-encodes literal numeric/boolean/collection parameter defaults and option values, as required by the target string schema;
- validates static enum and shape mismatches instead of deferring known errors to a failed build;
- preserves script text and other literal strings unless they contain a real Terraform reference or an explicit script-order selector;
- drops the same ignored entries as template push (`.git/`, `.terraform/`, `.DS_Store`, and `*.tfstate`);
- rejects unsafe paths, duplicate paths, non-regular entries, and extensions outside the target allowlist;
- writes regular files in path order with normalized tar timestamps and ownership while preserving file modes.

Transforming an already transformed archive produces byte-identical output and the same SHA-256.

## Provider lifecycle and projection

`libredev_script` and `libredev_env` are offline declaration resources. Plan/apply preserves configuration and a stable UUIDv7 id; refresh echoes state. `libredev_workspace_tags` echoes its tag map. `libredev_script_order` echoes rules without dropping or reordering selectors. External authentication remains deferred and returns an error from validation and reads; its sensitive token is never returned.

The existing extractor/projection remains the execution semantics layer: env `replace`/`append`/`prepend`/`error` merging, direct-agent env precedence, script dependency requirements, phase filtering, and same-agent checks are preserved. Every script-order selector must resolve. Selectors for known devcontainer-child scripts are not mistaken for unknown types, although those child scripts remain in the raw-state projection path rather than the main agent tree.

## Refusals before upload

The importer refuses the affected version and produces no transformed upload bytes for:

- `coder_external_auth` or `libredev_external_auth`;
- any unreviewed `coder_*` or `libredev_*` type, including `coder_external_agent` and `coder_workspace_preset`;
- unsupported attributes or nested blocks, including Coder-only agent `dir`, `api_key_scope`, `startup_script_behavior`, `display_apps`/`resources_monitoring` blocks and other unsupported agent fields;
- Coder app `command` and `healthcheck` shapes, which cannot be mapped without changing semantics;
- `coder_metadata.daily_cost`, because the source cost units and the target generic-credit units are not interchangeable;
- invalid static enum values, negative script timeouts, malformed script-order rules, and known collection-shape mismatches;
- malformed HCL/JSON, unsafe or duplicate archive entries, symlinks/special files, and disallowed extensions.

Dynamic Terraform expressions are not evaluated by the importer. Their provider references are rewritten, and normal OpenTofu/provider validation handles their resolved values. A plan refusal does not upload that version; other independent import phases retain their existing plan/report behavior.

## Upload identity and idempotence

Each planned version records `archive_sha256` and `provider_rewrite`. Apply recomputes the transformation and refuses to upload if the bytes do not match the plan. The mapping file stores an optional `archive_sha256` on `template-version` rows. When the same hash and target version still exist, rerun skips both file upload and version creation/activation. Older mapping rows without a hash get one reconciliation upload and then converge. The mapping format remains `libredev-import/mapping/1`.
