-- Appearance accessibility extension (appearance-accessibility lane).
--
-- Additive-only: `theme_option` and `terminal_font` from 0029 are untouched.
-- The three new theme columns let an account run either mode of
-- `theme_mode`:
--   * `single` — one explicitly chosen theme stays in effect, the legacy
--     `theme_option` semantics;
--   * `sync`   — the browser's light/dark preference picks which slot
--     (`theme_light` / `theme_dark`) is active, so the two schemes can use
--     independent colorblind-accessible palettes.
-- Slot values come from the six independent LibreDev-owned palette
-- identifiers pinned by `reports/appearance-accessibility-lane.md` (and
-- mirrored by `libredev-types`' `APPEARANCE_PALETTES`). Slots stay NULL for
-- accounts that never chose one; the server answers GET with the slot
-- defaults (`light` / `dark`) and refuses a sync mode whose slots are unset.
--
-- Backfill per the lane contract: `system` accounts become `sync` (their OS
-- scheme already chose the scheme, and the default slots reproduce the exact
-- rendered colors), while `light`/`dark` accounts become `single`. New rows
-- default to `single` with unset slots, matching the shared-type default.
--
-- `terminal_font_size` is nullable and bounds-checked 8..=32 px; NULL means
-- unset and preserves the existing hard-coded 13px terminal rendering. The
-- smallint width is deliberate: the CHECK already keeps it inside i16.

ALTER TABLE users
  ADD COLUMN theme_mode text NOT NULL DEFAULT 'single'
    CONSTRAINT users_theme_mode_check
    CHECK (theme_mode IN ('single', 'sync')),
  ADD COLUMN theme_light text
    CONSTRAINT users_theme_light_check
    CHECK (theme_light IS NULL OR theme_light IN (
      'light',
      'dark',
      'solarized-light',
      'solarized-dark',
      'high-contrast-light',
      'high-contrast-dark'
    )),
  ADD COLUMN theme_dark text
    CONSTRAINT users_theme_dark_check
    CHECK (theme_dark IS NULL OR theme_dark IN (
      'light',
      'dark',
      'solarized-light',
      'solarized-dark',
      'high-contrast-light',
      'high-contrast-dark'
    )),
  ADD COLUMN terminal_font_size smallint
    CONSTRAINT users_terminal_font_size_check
    CHECK (terminal_font_size IS NULL OR (terminal_font_size BETWEEN 8 AND 32));

UPDATE users
   SET theme_mode = CASE WHEN theme_option = 'system' THEN 'sync' ELSE 'single' END,
       theme_light = 'light',
       theme_dark = 'dark';

COMMENT ON COLUMN users.theme_mode IS
  'Theme mode: single keeps the explicit theme_option in effect; sync follows the OS scheme through the theme_light/theme_dark palette slots.';
COMMENT ON COLUMN users.theme_light IS
  'Light-slot palette identifier while theme_mode is sync; NULL means unset and the server serves the light default.';
COMMENT ON COLUMN users.theme_dark IS
  'Dark-slot palette identifier while theme_mode is sync; NULL means unset and the server serves the dark default.';
COMMENT ON COLUMN users.terminal_font_size IS
  'Terminal font size in px (8-32); NULL is unset and preserves the 13px client default.';
