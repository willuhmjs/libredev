# Settings navigation discoverability

## What changed

- `site/src/routes/(app)/@me/settings/+layout.svelte`
  - Added **Schedule** (`/@me/settings/schedule`) and **Notifications** (`/@me/settings/notifications`) to the existing `SECTIONS` navigation.
  - The new entries use the existing shared label, resolved href, current-page styling, and native-link rendering. The schedule and notification page components were not changed.
- `site/src/lib/components/app-shell.svelte`
  - Kept the existing inbox previews and **No notifications** empty state.
  - Moved **Notification settings** into the common bell-menu items so it is present for both empty and nonempty inboxes, with href `/@me/settings/notifications`.
  - Existing primary-navigation active-state and keyboard behavior remain unchanged.

## Coverage added

- `site/src/routes/(app)/@me/settings/route.test.ts`
  - Covers the Schedule and Notifications labels and hrefs.
  - Pins the existing exact current-page styling and native keyboard-navigable settings links.
- `site/src/lib/components/app-shell.test.ts`
  - Evaluates the bell-menu derivation with an empty inbox and a nonempty inbox, checking that **Notification settings** is available in both cases.
  - Covers the notification-settings label/href and the dropdown's native menu-link keyboard affordance.
  - Pins the existing primary-navigation `aria-current` state.

## Files changed

- `site/src/routes/(app)/@me/settings/+layout.svelte`
- `site/src/lib/components/app-shell.svelte`
- `site/src/routes/(app)/@me/settings/route.test.ts` (new)
- `site/src/lib/components/app-shell.test.ts`
- `reports/settings-navigation-discoverability.md`

No server code, generated files, OpenAPI surface, Rust client/types modules, CLI files, or existing schedule/notification page implementations were edited.

## Validation still required

The tests were written but **not executed** under the write-only restriction. Validation remains required:

- Run the focused settings route and app-shell component tests.
- Run the site Svelte/TypeScript checks.
- Exercise keyboard navigation and current-page state in a browser, including empty and nonempty notification inboxes.
