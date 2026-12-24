# Workspace parameters dashboard

## Implemented

- Replaced the placeholder at `site/src/routes/(app)/@[owner]/[workspace]/settings/parameters/+page.svelte` with a working settings workflow.
- Queries `GET /workspaces/{workspaceId}/builds` and selects the greatest `build_number`, rather than relying on response order. An empty list renders the no-build empty state.
- Added the typed reader `getBuildParameters(buildId): Promise<BuildParameter[]>` for `GET /builds/{buildId}/parameters` in `site/src/lib/api/builds.ts`, plus `buildParametersQueryOptions` and its cache key in `site/src/lib/api/queries/workspaces.ts`.
- Loads the selected build's version schemas through the existing `templateVersionParametersQueryOptions` query and reuses `WorkspaceCreationParameters`, `createParameterEvaluator`, `createEvaluationTransport`, `pruneHiddenValues`, and `evaluationFromValidations`.
- Extended the evaluation transport with an optional `previous` value list for both WebSocket frames and the one-shot fallback. Existing creation-page callers keep their previous behavior when it is omitted.
- Submits through the existing `workspaceBuildMutationOptions` / `createBuild` path as `POST /workspaces/{workspaceId}/builds` with:
  - `transition: "start"` (the existing restart operation),
  - `template_version_id` pinned to the build whose values were read,
  - `rich_parameter_values` containing only edited values.
- Added loading, refresh-error, unavailable, no-build, empty-parameter, evaluation-error, submission-error, and success states. Forms have labels, required semantics, field IDs, `aria-invalid`, `aria-describedby`, and live error/status regions.

## Redaction and validation behavior

- Sensitive build rows are never copied into form state or evaluation `previous` values. The `<redacted>` marker is never rendered or submitted as an override.
- Sensitive inputs are always password inputs and never use schema defaults or build markers as placeholders.
- Unchanged inherited secrets are omitted from `rich_parameter_values`; newly entered or explicitly cleared sensitive values are submitted only after an edit.
- Required empty values are checked locally, dynamic server diagnostics remain field-level errors, and API validation envelopes are mapped back to their fields. Editing a mismatched value schedules a fresh evaluation and clears the mismatch when valid.
- The start guard matches the workspace page's active/running restrictions and also refuses deleted workspaces.

## Exact frontend API calls and components

| Purpose               | Call / component                                                                                                        |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| Resolve workspace     | `workspaceByNameQueryOptions`                                                                                           |
| Select latest build   | `workspaceBuildsQueryOptions` → `GET /workspaces/{workspaceId}/builds`                                                  |
| Read effective values | `buildParametersQueryOptions` → `getBuildParameters` → `GET /builds/{buildId}/parameters`                               |
| Read form schemas     | `templateVersionParametersQueryOptions` → `GET /templates/{templateId}/versions/{versionId}/parameters`                 |
| Evaluate edits        | `createEvaluationTransport` → `POST /templates/{templateId}/versions/{versionId}/parameters/evaluate` or `/evaluate-ws` |
| Render/edit           | `WorkspaceCreationParameters` with build baseline props                                                                 |
| Start/restart         | `workspaceBuildMutationOptions` → `createBuild` → `POST /workspaces/{workspaceId}/builds`                               |

Pure adaptation helpers live in `site/src/lib/workspace-parameters.ts`; they continue to use the existing `BuildParameter` wire type rather than introducing a parallel parameter DTO.

## Tests and checks

Focused Vitest command:

```sh
pnpm exec vitest run src/lib/workspace-parameters.test.ts src/lib/api/builds.test.ts src/lib/api/queries/workspaces.test.ts src/lib/parameter-evaluation.test.ts src/lib/api/parameters.test.ts
```

Result: **5 test files passed, 63 tests passed**. Coverage includes latest-build selection, empty/no-build data, redaction, required mismatch repair, override and start request bodies, start/restart guards, API reader and mutation errors, query gating, and previous-value evaluation over both transports.

- Targeted ESLint on all owned files: **passed**.
- Targeted Prettier check on all owned files: **passed**.
- `pnpm exec svelte-check --tsconfig ./tsconfig.json`: **passed with 0 errors**. The final run reports 39 deprecation warnings in 18 files, including the repository's `{@const}` style; there are no type or Svelte errors in the owned parameters files.

## Generated types and scope

- `site/src/lib/api/types.gen.ts`, `openapi.json`, server code, Rust client, CLI, and generated files were not edited.
- No generated-type follow-up is required for this workflow: the reader returns the existing `BuildParameter[]`, schemas use existing generated schema types, and the start body uses the existing handwritten `CreateBuildRequest` in `site/src/lib/api/builds.ts`.
- No live systems were accessed and no server evaluation behavior was changed.
