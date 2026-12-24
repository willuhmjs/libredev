import { expect, test } from "@playwright/test";
import type { Page as BrowserPage } from "@playwright/test";
import type { PermissionsView } from "../../site/src/lib/api/sharing";
import type { Group, User } from "../../site/src/lib/api/types.gen";
import {
  fulfillJson,
  mockShell,
  templateFixture,
  uniqueIdentity,
  userFixture,
  versionFixture,
  wirePage,
  workspaceFixture,
} from "../support/wire";

/**
 * Sharing surfaces (workspace settings/sharing + template
 * settings/permissions) against the ACL permission routes. The mock keeps
 * a live `PermissionsView` in closure state so mutations behave like the
 * server (PUT replaces one principal, DELETE prunes actions or the whole
 * entry) and every answer carries the fresh view.
 */

interface PermissionMock {
  view: PermissionsView;
  puts: Record<string, unknown>[];
  deletes: Record<string, unknown>[];
}

const WORKSPACE_ACTIONS = ["read", "connect", "start", "stop", "update", "delete"];
const TEMPLATE_ACTIONS = ["read", "update", "delete"];

function applyMutation(
  state: PermissionMock,
  body: Record<string, unknown>,
  remove: boolean,
): void {
  const type = body.principal_type as "user" | "group";
  const id = body.principal_id as string;
  const actions = body.actions as string[] | undefined;
  const index = state.view.grants.findIndex(
    (grant) => grant.principal_type === type && grant.principal_id === id,
  );
  if (remove) {
    if (index >= 0) {
      if (!actions) state.view.grants.splice(index, 1);
      else {
        const kept = state.view.grants[index].actions.filter((a) => !actions.includes(a));
        if (kept.length === 0) state.view.grants.splice(index, 1);
        else state.view.grants[index].actions = kept;
      }
    }
    return;
  }
  if (index >= 0) state.view.grants[index].actions = [...(actions ?? [])];
  else
    state.view.grants.push({
      principal_type: type,
      principal_id: id,
      principal_name: type === "user" ? "teammate" : "platform",
      principal_display_name: type === "user" ? "Teammate" : "Platform",
      actions: [...(actions ?? [])],
    });
}

async function mockPermissions(
  page: BrowserPage,
  path: string,
  state: PermissionMock,
): Promise<void> {
  await page.route(`**${path}`, async (route) => {
    const request = route.request();
    const body = (request.postDataJSON() ?? {}) as Record<string, unknown>;
    if (request.method() === "GET") {
      await fulfillJson(route, state.view);
      return;
    }
    if (request.method() === "PUT") {
      state.puts.push(body);
      applyMutation(state, body, false);
      await fulfillJson(route, state.view);
      return;
    }
    if (request.method() === "DELETE") {
      state.deletes.push(body);
      applyMutation(state, body, true);
      await fulfillJson(route, state.view);
      return;
    }
    await route.fallback();
  });
}

function groupFixture(organizationId: string, name: string): Group {
  return {
    id: `group-${name}`,
    organization_id: organizationId,
    name,
    display_name: name[0].toUpperCase() + name.slice(1),
    avatar_url: "",
    source: "user",
    members_count: 3,
    quota_allowance_credits: null,
    quota_allowance_ms: 0,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
}

function teammate(): User {
  return {
    ...userFixture(uniqueIdentity("teammate")),
    id: "user-teammate",
    username: "teammate",
    name: "Teammate",
  };
}

function existingGrant(): PermissionsView["grants"][number] {
  const mate = teammate();
  return {
    principal_type: "user",
    principal_id: mate.id,
    principal_name: mate.username,
    principal_display_name: mate.name,
    actions: ["read", "connect"],
  };
}

test.describe("workspace sharing settings", () => {
  async function mockWorkspacePage(
    page: BrowserPage,
    state: PermissionMock,
    options: { users?: User[]; groups?: Group[] } = {},
  ) {
    const identity = uniqueIdentity("e2e-sharing");
    const user = userFixture(identity);
    const template = templateFixture(identity, user);
    const version = versionFixture(template);
    const workspace = workspaceFixture(identity, user, template, version);
    const baseURL = test.info().project.use.baseURL;
    if (typeof baseURL !== "string") throw new Error("The site project requires a baseURL");
    await page.context().addCookies([
      { name: "libredev_csrf", value: "e2e-csrf-proof", url: baseURL },
    ]);
    await mockShell(page, user);
    await page.route("**/api/v1/**", async (route) => {
      const request = route.request();
      const method = request.method();
      const url = new URL(request.url());
      if (method === "GET" && url.pathname === "/api/v1/workspaces") {
        await fulfillJson(route, wirePage([workspace]));
        return;
      }
      if (method === "GET" && url.pathname === "/api/v1/users") {
        const items = (options.users ?? []).filter((candidate) =>
          url.searchParams.get("q")
            ? candidate.username.includes(url.searchParams.get("q") ?? "")
            : true,
        );
        await fulfillJson(route, wirePage(items));
        return;
      }
      if (method === "GET" && url.pathname === `/api/v1/organizations/${workspace.organization_id}/groups`) {
        await fulfillJson(route, { groups: options.groups ?? [] });
        return;
      }
      await route.fallback();
    });
    await mockPermissions(page, `/api/v1/workspaces/${workspace.id}/permissions`, state);
    return { identity, user, workspace };
  }

  test("owner manages grants: list, toggle, grant, confirm-remove", async ({ page }) => {
    const state: PermissionMock = {
      view: {
        grants: [existingGrant()],
        can_manage: true,
        available_actions: WORKSPACE_ACTIONS,
      },
      puts: [],
      deletes: [],
    };
    const { identity, workspace } = await mockWorkspacePage(page, state, {
      users: [teammate()],
    });

    await page.goto(`/@${identity.username}/${workspace.name}/settings/sharing`);

    // Scope every assertion to its landmark: the grants list and the
    // picker both contain the same principal text, and the picker stays
    // mounted while its entry is already shared ("pick to replace"), so
    // unscoped locators are ambiguous.
    const grants = page.getByRole("region", { name: "Current permissions" });
    const grantSection = page.getByRole("region", { name: "Grant access" });
    const row = grants.getByRole("listitem").filter({ hasText: "@teammate" });
    await expect(row).toBeVisible();
    await expect(row.getByLabel("View")).toBeChecked();
    await expect(row.getByLabel("Connect")).toBeChecked();
    await expect(row.getByLabel("Delete")).not.toBeChecked();

    // Toggling an action on replaces the set via PUT (union with current).
    const putPromise = page.waitForResponse(
      (response) =>
        response.request().method() === "PUT" &&
        new URL(response.url()).pathname === `/api/v1/workspaces/${workspace.id}/permissions`,
    );
    await row.getByLabel("Stop").check();
    const putBody = (await putPromise).request().postDataJSON();
    expect(putBody).toEqual({
      principal_type: "user",
      principal_id: "user-teammate",
      actions: ["read", "connect", "stop"],
    });

    // Add flow: search users, pick, choose actions. Picking an already
    // shared principal previews the replace semantics; saving with only
    // Delete checked replaces the stored set with exactly ["delete"].
    await page.getByPlaceholder(/Search people/).fill("teammate");
    await grantSection.getByRole("button", { name: "Search", exact: true }).click();
    await grantSection.getByRole("button", { name: /@teammate/ }).click();
    await grantSection.getByLabel("Delete", { exact: true }).check();
    await grantSection.getByRole("button", { name: "Update access" }).click();
    await expect
      .poll(() => state.puts.length, { timeout: 5_000 })
      .toBe(2);
    expect(state.puts[1]).toEqual({
      principal_type: "user",
      principal_id: "user-teammate",
      actions: ["delete"],
    });

    // Remove goes through the confirmation dialog and drops the entry.
    await row.getByRole("button", { name: "Remove" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByText("Teammate", { exact: true })).toBeVisible();
    await dialog.getByRole("button", { name: "Remove", exact: true }).click();
    await expect
      .poll(() => state.deletes.length, { timeout: 5_000 })
      .toBe(1);
    expect(state.deletes[0]).toEqual({
      principal_type: "user",
      principal_id: "user-teammate",
    });
    await expect(row).toBeHidden();
    await expect(page.getByText("No shared access yet")).toBeVisible();
  });

  test("read-only caller sees the list without controls", async ({ page }) => {
    const state: PermissionMock = {
      view: {
        grants: [existingGrant()],
        can_manage: false,
        available_actions: WORKSPACE_ACTIONS,
      },
      puts: [],
      deletes: [],
    };
    const { identity, workspace } = await mockWorkspacePage(page, state);

    await page.goto(`/@${identity.username}/${workspace.name}/settings/sharing`);
    const row = page
      .getByRole("region", { name: "Current permissions" })
      .getByRole("listitem")
      .filter({ hasText: "@teammate" });
    await expect(row).toBeVisible();
    await expect(row.getByLabel("View")).toBeDisabled();
    await expect(row.getByRole("button", { name: "Remove" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Grant access" })).toHaveCount(0);
    await expect(
      page.getByText(/requires the owner of\s+this workspace or a role with the share permission/),
    ).toBeVisible();

    // Mutations can never be attempted from this state.
    expect(state.puts).toEqual([]);
    expect(state.deletes).toEqual([]);
  });

  test("workspace lookup failure renders the unavailable state", async ({ page }) => {
    const identity = uniqueIdentity("e2e-sharing-err");
    const user = userFixture(identity);
    await mockShell(page, user);
    await page.route("**/api/v1/**", async (route) => {
      const request = route.request();
      if (request.method() === "GET" && new URL(request.url()).pathname === "/api/v1/workspaces") {
        await fulfillJson(route, { code: "INTERNAL", message: "Database is resting" }, 500);
        return;
      }
      await route.fallback();
    });
    await page.goto(`/@${identity.username}/whatever/settings/sharing`);
    await expect(page.getByText("Sharing unavailable")).toBeVisible();
  });
});

test.describe("template permissions settings", () => {
  test("group grants and the template action vocabulary", async ({ page }) => {
    const identity = uniqueIdentity("e2e-tplperms");
    const user = userFixture(identity);
    const template = templateFixture(identity, user);
    const group = groupFixture(template.organization_id, "platform");
    const state: PermissionMock = {
      view: { grants: [], can_manage: true, available_actions: TEMPLATE_ACTIONS },
      puts: [],
      deletes: [],
    };
    const baseURL = test.info().project.use.baseURL;
    if (typeof baseURL !== "string") throw new Error("The site project requires a baseURL");
    await page.context().addCookies([
      { name: "libredev_csrf", value: "e2e-csrf-proof", url: baseURL },
    ]);
    await mockShell(page, user);
    await page.route("**/api/v1/**", async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (request.method() === "GET" && url.pathname === "/api/v1/templates") {
        await fulfillJson(route, { items: [template], total: 1 });
        return;
      }
      if (
        request.method() === "GET" &&
        url.pathname === `/api/v1/organizations/${template.organization_id}/groups`
      ) {
        await fulfillJson(route, { groups: [group] });
        return;
      }
      await route.fallback();
    });
    await mockPermissions(page, `/api/v1/templates/${template.id}/permissions`, state);

    await page.goto(`/templates/${template.name}/settings/permissions`);
    await expect(page.getByText("No shared access yet")).toBeVisible();

    // The template lane offers exactly read/update/delete (labels: View,
    // Edit, Delete — no Connect/Start/Stop). Landmark scoping keeps the
    // picker and the granted row unambiguous after the grant renders.
    const grants = page.getByRole("region", { name: "Current permissions" });
    const grantSection = page.getByRole("region", { name: "Grant access" });
    await grantSection.getByRole("button", { name: "Group", exact: true }).click();
    await grantSection.getByRole("button", { name: /@platform/ }).click();
    await expect(page.getByLabel("Connect")).toHaveCount(0);
    await grantSection.getByLabel("Edit", { exact: true }).check();
    await grantSection.getByRole("button", { name: "Grant access" }).click();
    await expect
      .poll(() => state.puts.length, { timeout: 5_000 })
      .toBe(1);
    expect(state.puts[0]).toEqual({
      principal_type: "group",
      principal_id: group.id,
      actions: ["update"],
    });
    await expect(grants.getByRole("listitem").filter({ hasText: "@platform" })).toBeVisible();
  });

  test("unknown template answers with the not-found state", async ({ page }) => {
    const identity = uniqueIdentity("e2e-tplperms-404");
    const user = userFixture(identity);
    await mockShell(page, user);
    await page.route("**/api/v1/templates", async (route) => {
      await fulfillJson(route, { items: [], total: 0 });
    });
    await page.goto(`/templates/nope/settings/permissions`);
    // The template layout short-circuits unresolvable names, so the page
    // content never mounts; the layout's error state is the answer.
    await expect(page.getByText("Template unavailable")).toBeVisible();
  });
});
