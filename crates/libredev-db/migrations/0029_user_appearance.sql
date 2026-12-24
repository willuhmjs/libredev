-- Per-user appearance preferences. Defaults preserve the existing system
-- theme and bundled JetBrains Mono terminal font for accounts created before
-- this migration.
ALTER TABLE users
  ADD COLUMN theme_option text NOT NULL DEFAULT 'system'
    CONSTRAINT users_theme_option_check
    CHECK (theme_option IN ('system', 'light', 'dark')),
  ADD COLUMN terminal_font text NOT NULL DEFAULT 'jetbrains-mono'
    CONSTRAINT users_terminal_font_check
    CHECK (terminal_font IN (
      'jetbrains-mono',
      'fira-code',
      'source-code-pro',
      'ibm-plex-mono',
      'geist-mono',
      'system-mono'
    ));

COMMENT ON COLUMN users.theme_option IS
  'Self-service UI theme: system follows the OS, light and dark force a scheme.';
COMMENT ON COLUMN users.terminal_font IS
  'Self-service monospace family used by code and terminal surfaces. Named families use installed fonts with a generic monospace fallback.';
