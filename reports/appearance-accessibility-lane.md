# Appearance accessibility lane

Date: 2026-12-23

Lane: server/Svelte appearance settings — two appearance-accessibility
findings implemented as one additive change:

1. Independent theme modes and per-scheme colorblind-accessible palettes
   (`theme_mode` / `theme_light` / `theme_dark`).
2. Optional `terminal_font_size` with server bounds and an unset default that
   preserves the historical 13px terminal rendering.

**This lane is code-complete but NOT yet validated: no build, migration run,
or test execution was performed in this session (write-only lane).** All
tests below are written and awaiting the owner/integration run.

## Vocabulary authority

`libredev-types/src/account.rs` (owned by the domain-SDK/account-recovery
lane) already pinned this contract and names this report as the authority.
This lane implements exactly that vocabulary and **did not edit**
`libredev-types/src/account.rs` or `libredev-client/src/account.rs`:

- `THEME_MODES = ["single", "sync"]` — `single` keeps the explicit
  `theme_option` in effect (legacy semantics); `sync` follows the browser
  light/dark preference through the palette slots.
- `APPEARANCE_PALETTES = ["light", "dark", "solarized-light",
  "solarized-dark", "high-contrast-light", "high-contrast-dark"]` — the six
  independent LibreDev-owned palette options (kebab-case; each id embeds its
  light/dark scheme).
- `TERMINAL_FONT_SIZE_MIN = 8`, `TERMINAL_FONT_SIZE_MAX = 32`,
  `TERMINAL_FONT_SIZE_DEFAULT = 13` (unset renders 13px).
- GET answers `theme_light`/`theme_dark` as non-null strings (slot defaults
  `light`/`dark`) and `terminal_font_size: null` when unset; PUT is a sparse
  merge where omitted fields are preserved and explicit JSON `null` is
  rejected for the string fields.

The server module mirrors these constants
(`crates/libredev-server/src/users/appearance.rs`) and the client mirrors the
types (`site/src/lib/appearance.ts`). Any rename must move this report, the
server module, the client module, and `libredev-types` together.

## Semantics implemented

### Server (`crates/libredev-server/src/users/appearance.rs`)

- `GET /users/me/appearance` returns `theme_option`, `terminal_font`
  (unchanged) plus `theme_mode`, `theme_light`, `theme_dark`,
  `terminal_font_size`. NULL slots read as the wire defaults so the payload
  always decodes into the shared non-null SDK fields.
- `PUT` keeps the sparse-merge contract: omitted field → stored value
  preserved (COALESCE); string fields reject explicit `null`; an empty object
  is still `VALIDATION_FAILED`.
- Closed vocabularies validated per field: `theme_mode` ∈ {single, sync},
  `theme_light`/`theme_dark` ∈ six palettes.
- **Sync-slot validation:** validated against the post-merge state (the
  handler reads the current `theme_mode`/slots first). Effective sync mode
  with a missing slot (stored NULL and not named in the request) → 400 with
  `validations[0].field` naming `theme_light` or `theme_dark`. Single mode
  may keep unset slots (legacy shape), so sparse updates that only touch
  `theme_option`/`terminal_font` never trip the requirement.
- **Font size:** integers only; 8..=32 inclusive enforced server-side
  (`must be between 8 and 32 pixels`) and duplicated by the DB CHECK.
  Tri-state body handling: omitted → preserve; integer → set; explicit
  `null` → clear back to unset. The `null`-clears form is a deliberate
  superset of the shared SDK type (`Option<u16>` with `skip_serializing_if`,
  which never emits null), so SDK clients cannot send it accidentally; it
  exists so the Svelte form can return an account to the true unset/13px
  state. Documented in the module header for the DTO owner.

### Migration (`crates/libredev-db/migrations/0055_appearance_accessibility.sql`)

- Additive `ALTER TABLE users ADD COLUMN` only: `theme_mode`
  (NOT NULL DEFAULT `'single'`, CHECK), nullable `theme_light`/`theme_dark`
  (CHECK against the six ids), nullable `terminal_font_size smallint`
  (CHECK 8..=32 or NULL). `theme_option`/`terminal_font` untouched; no FKs,
  triggers, or brand tokens; forward-only.
- Backfill UPDATE: `theme_option = 'system'` → `theme_mode = 'sync'`;
  `light`/`dark` → `'single'`. Every existing row gets the slot defaults
  (`theme_light='light'`, `theme_dark='dark'`), which reproduce the exact
  pre-extension rendering and satisfy the sync-slot requirement for the
  backfilled sync accounts. Rows created after the migration default to
  single mode with unset slots, matching `libredev-types`'
  `AppearanceSettings::default()` decode behavior.

### Migration sequence re-audit and steward handoff

- Re-audited `crates/libredev-db/migrations` at the start of this lane:
  unique contiguous prefixes **0001–0053** (latest
  `0053_idpsync_settings.sql`); no 0054+ file on disk; no duplicate prefixes
  (verified again after adding this file).
- `0054` was **not** assumed free: `reports/openapi-surface-integration.md`
  carries the active **connection-audit lifecycle** assignment that requires
  its own independent schema migration and was directed at the then-next-free
  0054, and `reports/runtime-idp-sync-store-lane.md` likewise points later
  claims at 0054 for re-audit. This lane therefore **skipped 0054** — and the
  reservation proved necessary: `0054_connection_audit_lifecycle.sql` landed
  mid-lane from that owner (re-checked: it does not touch `users` or any
  appearance column).
- **Claimed prefix: `0055_appearance_accessibility`.** Steward handoff:
  - `0054` → `0054_connection_audit_lifecycle.sql` (connection-audit lane,
    landed; no overlap with this lane's columns).
  - `0055` → this lane (this file + tests + report, together).
  - **Next free prefix after this lane: `0056`** (re-audit at claim time; the
    chain is now contiguous `0001`–`0055` with no duplicates).
- No existing migration file was edited.

### Client (`site/src/lib/appearance.ts`, `tokens.css`, page, terminal)

- Additive exports: `THEME_MODE_OPTIONS`, `PALETTE_OPTIONS` (six labelled
  options), `LIGHT_SLOT_DEFAULT_PALETTE`/`DARK_SLOT_DEFAULT_PALETTE`,
  `TERMINAL_FONT_SIZE_MIN/MAX/DEFAULT`, guards (`isThemeMode`, `isPalette`,
  `isTerminalFontSize`), `normalizeThemeMode` (client-side twin of the
  migration backfill: missing mode → system→sync, light/dark→single),
  `resolveSlotPalette`, `resolveActivePalette`, `paletteScheme`, and
  `terminalFontSize` (unset/invalid → 13).
- `normalizeAppearance` coerces older/partial responses with the same rules
  the server uses; `AppearanceSettings` gained the four additive fields and
  `AppearanceUpdate` accepts an explicit `terminal_font_size: null` to clear.
- `applyAppearance` now resolves the **independent palette**: `sync` reads
  the slot of the current OS scheme (this is what flips on a `matchMedia`
  change — `appearance-controller.svelte` already re-invokes
  `applyAppearance` with the new OS scheme, so no controller change was
  needed), `single` keeps the legacy `theme_option` resolution. The root
  gets `data-palette` (active palette) and `data-theme-mode`, while
  `data-theme` stays the concrete light/dark scheme **of the active
  palette**, so a light palette chosen into the dark slot still renders
  light and xterm/CSS keep agreeing. `clearAppearance` removes the new
  attributes.
- `tokens.css`: six `:root[data-palette=…]` blocks placed after the media
  and `data-theme` blocks (equal-or-higher specificity, later order wins),
  each defining the complete semantic + terminal token set:
  - `light` / `dark` — pinned copies of the existing validated values, so
    backfilled accounts render identically (preservation guarantee).
  - `solarized-light` / `solarized-dark` — LibreDev implementation of the
    public Solarized system with AA-adjusted text hues.
  - `high-contrast-light` / `high-contrast-dark` — WCAG-oriented, heavy
    borders, ANSI and semantic hues separated by luminance as well as hue
    (protan/deutan red-green and tritan blue-yellow pairs stay distinct).
  Nothing copies Coder theme source or branding; the brand ramp
  (`--color-brand-*`) is never re-tinted by a palette.
- Settings page
  (`site/src/routes/(app)/@me/settings/appearance/+page.svelte`): labelled
  "Theme mode" radiogroup (Single theme / Sync with OS); the legacy theme
  radios remain visible in single mode with their existing accessible
  names; sync mode exposes labelled "Light palette"/"Dark palette" selects
  over the six options; a labelled custom-size checkbox + "Terminal font
  size (px)" number input (min 8 / max 32, whole pixels, client pre-check)
  with an unset "Using the default 13px" state; the terminal preview renders
  at the previewed size (`data-testid="terminal-font-size-preview"`). Save
  sends the additive update (`null` clears the size), then
  **setQueryData + invalidateQueries** on `appearanceQueryKey(me.id)` so the
  root controller and terminal converge. Existing e2e testids/labels
  (`code-preview`, `terminal-preview`, "Terminal font", "Follow OS
  (default)", "Force dark") are preserved; the always-visible checkbox label
  was worded to avoid Playwright `getByLabel("Terminal font")` substring
  collisions.
- `Terminal.svelte`: the normalized size is applied **both** at xterm
  construction (`fontSize: terminalFontSize(appearance.data
  ?.terminal_font_size)`) and in `syncAppearance` (live query updates and
  root changes); the MutationObserver filter watches `data-palette` too, and
  `syncAppearance` now re-reads the full ANSI token set so palette switches
  reach a live terminal.

## Files changed

- `crates/libredev-db/migrations/0055_appearance_accessibility.sql` (new)
- `crates/libredev-server/src/users/appearance.rs`
- `crates/libredev-server/tests/appearance_pg.rs` (extended)
- `crates/libredev-db/tests/appearance_migration.rs` (extended)
- `site/src/lib/appearance.ts`
- `site/src/lib/appearance.test.ts` (extended)
- `site/src/lib/api/queries/appearance.test.ts` (extended)
- `site/src/lib/tokens/tokens.css`
- `site/src/lib/terminal/Terminal.svelte`
- `site/src/routes/(app)/@me/settings/appearance/+page.svelte`
- `e2e/tests/appearance.spec.ts` (fixture literals extended to satisfy the
  widened `AppearanceSettings` type; scenarios unchanged)
- `reports/appearance-accessibility-lane.md` (this file)

Deliberately untouched: `libredev-types/src/account.rs`,
`libredev-client/src/account.rs` (account-recovery lane), `openapi.json` and
generated types, the OpenAPI surface/inventory (`crates/xtask/src/surface.rs`),
authorization core, other settings pages, existing migrations.

## Exact DTO/client handoffs left for integration

1. **Surface inventory** (`xtask/src/surface.rs` ~lines 756–768): the
   appearance GET/PUT object rows still list only
   `theme_option`/`terminal_font`. They need `theme_mode: Str`,
   `theme_light: Str`, `theme_dark: Str` added as required GET members
   (`req`) and optional PUT members (`opt`), plus `terminal_font_size`
   (`Res`/`Req` optional integer; the route treats explicit null as
   clear). OpenAPI regeneration and inventory diff belong to the
   surface/integration owner.
2. **`openapi.json` + `site/src/lib/api/types.gen.ts`** regeneration picks
   the additive fields up; nothing on this lane consumes the generated
   appearance types (the client uses `site/src/lib/appearance.ts`).
3. **SDK**: `libredev-types::AppearanceUpdate` cannot express "clear the
   size" (documented as intentional). If product later wants SDK-side reset,
   the account-recovery lane adds it there against this route's `null`
   behavior; the server is already compatible.
4. `reports/migration-coordination.md` / `openapi-surface-integration.md`
   stewards should record: `0054` taken by connection-audit
   (`0054_connection_audit_lifecycle.sql`), `0055` taken by this lane, next
   free `0056`.

## Tests written (NOT executed — write-only lane)

- `crates/libredev-db/tests/appearance_migration.rs`
  - `accessibility_backfill_maps_theme_option_to_modes_and_slots` — pre-0055
    chain + three legacy accounts (`system`/`light`/`dark`), full migrate,
    asserts sync/single/single backfill, slot defaults, unset size, and the
    new-row default shape (single, NULL slots).
  - `accessibility_columns_enforce_mode_palette_and_size_constraints` —
    rejects bad modes/palettes/sizes (7, 33, 0, −1), accepts 8/13/32/NULL
    and NULL slots.
- `crates/libredev-server/src/users/appearance.rs` unit tests — additive
  defaults (single/light/dark/unset), omitted-vs-null-vs-unknown tri-state
  parsing for the size, string-null rejection for the new strings, closed
  vocabularies, inclusive 8..=32 bounds, sync-slot requirement matrix,
  six-unique-palette vocabulary.
- `crates/libredev-server/tests/appearance_pg.rs`
  `accessibility_fields_validate_modes_slots_and_size_bounds` — GET defaults
  over the wire, validation envelope (`validations[0].field` =
  `theme_light` for slot-less sync switch), sync round-trip + persistence,
  sparse `theme_option`-only update preserving both slots and the unset
  size, inclusive 8/32 acceptance, explicit-null clear back to DB NULL.
- `site/src/lib/appearance.test.ts` — migration-twin backfill of
  `theme_mode`, palette/slot coercion, six-option vocabulary, sync slot
  resolution across an OS-scheme flip, single-mode pinning, damaged-slot
  fallback, 8..=32 whole-pixel guard, unset→13px, and root
  `data-palette`/`data-theme`/`data-theme-mode` application incl. the
  light-palette-in-dark-slot rule and `clearAppearance`.
- `site/src/lib/api/queries/appearance.test.ts` — additive sparse PUT passes
  the new fields and the explicit `null` clear through byte-for-byte.
- Still required from validation: `cargo test -p libredev-db`,
  `cargo test -p libredev-server` (appearance suites), site `vitest` for
  appearance/query tests, `svelte-check`, and the Playwright appearance spec
  — none were run here.

## Known trade-offs

- Sync mode derives the scheme from the **OS**, ignoring `theme_option`
  while active (matches the shared-type documentation); `theme_option` is
  kept in sync by single mode and remains the stored legacy value otherwise,
  so an SDK client that only knows `theme_option` sees stable, meaningful
  data and the migration backfill keeps behavior identical.
- The size-clear via explicit `null` is server/Svelte-only by design (see
  handoff #3).
- Palette blocks intentionally do not re-tint `--color-brand-*`; branding
  stays fixed while every functional/semantic/ANSI surface re-colors.
