import { randomUUID } from "node:crypto";

import type { Page as BrowserPage, Route } from "@playwright/test";
import type {
  BootstrapResponse,
  LocalBuildInfo,
  Page,
  User,
  UserRef,
  UserView,
} from "../../site/src/lib/api/types.gen";
import type { BuildView, JobView } from "../../site/src/lib/api/builds";
import type {
  TemplateRecord,
  TemplateVersionRecord,
} from "../../site/src/lib/api/templates";
import type { WorkspaceView } from "../../site/src/lib/api/workspaces";

export interface Identity {
  email: string;
  username: string;
  password: string;
  template: string;
  workspace: string;
}

export function uniqueIdentity(prefix: string): Identity {
  const suffix = randomUUID().replaceAll("-", "").slice(0, 12);
  const username = `${prefix}-${suffix}`;
  return {
    email: `${username}@example.test`,
    username,
    password: `E2E!${randomUUID()}aA9`,
    template: `${prefix}-template-${suffix}`,
    workspace: `${prefix}-workspace-${suffix}`,
  };
}

export function wirePage<T>(items: T[]): Page<T> {
  return { items, next_cursor: null };
}

export function userFixture(identity: Identity): User {
  const now = new Date().toISOString();
  return {
    id: randomUUID(),
    username: identity.username,
    name: identity.username,
    avatar_url: "",
    email: identity.email,
    created_at: now,
    updated_at: now,
    last_seen_at: null,
    status: "active",
    login_type: "password",
    is_service_account: false,
    organization_ids: [randomUUID()],
    roles: [],
  };
}

export function bootstrapFixture(
  identity: Identity,
  user: User,
): BootstrapResponse {
  const view: UserView = {
    id: user.id,
    email: user.email,
    username: user.username,
    role: "owner",
    status: user.status,
    created_at: user.created_at,
  };
  return { user: view, session_token: `e2e-session-${randomUUID()}` };
}

function userRef(user: User): UserRef {
  return {
    id: user.id,
    username: user.username,
    name: user.name,
    avatar_url: user.avatar_url,
  };
}

export function templateFixture(
  identity: Identity,
  user: User,
): TemplateRecord {
  const now = new Date().toISOString();
  return {
    id: randomUUID(),
    organization_id: user.organization_ids[0],
    name: identity.template,
    display_name: identity.template,
    description: "Transport contract fixture",
    icon: "",
    provisioner: "terraform",
    active_version_id: randomUUID(),
    created_by: user.id,
    deprecated_reason: "",
    allow_renames: false,
    created_at: now,
    updated_at: now,
  };
}

export function versionFixture(
  template: TemplateRecord,
): TemplateVersionRecord {
  const now = new Date().toISOString();
  return {
    id: template.active_version_id ?? randomUUID(),
    template_id: template.id,
    organization_id: template.organization_id,
    name: "v1",
    message: "Transport contract fixture",
    readme: "",
    source_file_id: randomUUID(),
    import_job_id: randomUUID(),
    archived: false,
    job_status: "succeeded",
    workspace_count: 0,
    created_at: now,
    updated_at: now,
  };
}

export function workspaceFixture(
  identity: Identity,
  user: User,
  template: TemplateRecord,
  version: TemplateVersionRecord,
): WorkspaceView {
  const now = new Date().toISOString();
  const job: JobView = {
    id: randomUUID(),
    status: "succeeded",
    created_at: now,
    started_at: now,
    completed_at: now,
    canceled_at: null,
  };
  const build: BuildView = {
    id: randomUUID(),
    workspace_id: randomUUID(),
    workspace_name: identity.workspace,
    template_version_id: version.id,
    template_version_name: version.name,
    build_number: 1,
    transition: "start",
    reason: "initiator",
    initiator_id: user.id,
    job,
    // Derived spec-05 status: succeeded + start is running.
    status: "running",
    daily_cost_credits: null,
    daily_cost_ms: null,
    created_at: now,
    updated_at: now,
    has_external_agent: false,
  };
  return {
    id: build.workspace_id,
    name: identity.workspace,
    organization_id: user.organization_ids[0],
    owner: userRef(user),
    template_id: template.id,
    template_name: template.name,
    last_used_at: now,
    created_at: now,
    updated_at: now,
    is_prebuild: false,
    favorite: false,
    automatic_updates: "never",
    lock_updates: false,
    can_update: true,
    outdated: false,
    template_active_version_id: version.id,
    status: "running",
    latest_build: build,
  };
}

/** Cold-create responses start with a pending build and omit internal RBAC hints. */
export function createWorkspaceResponseFixture(
  workspace: WorkspaceView,
): WorkspaceView {
  const build = workspace.latest_build;
  if (!build) throw new Error("A create response fixture requires a first build");
  const created: WorkspaceView = {
    ...workspace,
    status: "pending",
    latest_build: {
      ...build,
      status: "pending",
      job: {
        ...build.job,
        status: "pending",
        started_at: null,
        completed_at: null,
      },
    },
  };
  delete created.can_update;
  return created;
}

export async function fulfillJson(
  route: Route,
  body: unknown,
  status = 200,
): Promise<void> {
  await route.fulfill({
    status,
    contentType: "application/json",
    body: JSON.stringify(body),
  });
}

/** Mock only unrelated shell traffic. Behavior under test registers later, more specific routes. */
export async function mockShell(page: BrowserPage, user: User): Promise<void> {
  await page.route("**/api/v1/**", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const key = `${request.method()} ${url.pathname}`;
    switch (key) {
      case "GET /api/v1/users/me":
        await fulfillJson(route, user);
        return;
      case "GET /api/v1/buildinfo":
        // Aligned with the delivered route: the site loads
        // `GET /buildinfo` (`LocalBuildInfo`, queries/meta.ts); the
        // branded `meta/build` shape is not served (R5.5 carry-on).
        await fulfillJson(route, {
          version: "0.0.0-e2e",
          commit: null,
          build_time: null,
          dirty: false,
          target_os: "linux",
          target_arch: "amd64",
          agent_api_version: "1.0.0",
          provisioner_api_version: "1.0.0",
          external_url: "http://127.0.0.1:3001",
        } satisfies LocalBuildInfo);
        return;
      case "GET /api/v1/settings/branding":
        await fulfillJson(route, {});
        return;
      case "POST /api/v1/authorization/check":
        await fulfillJson(route, { allow: true, reason: "granted" });
        return;
      case "GET /api/v1/regions":
        await fulfillJson(route, { regions: [] });
        return;
      case "GET /api/v1/notifications/inbox":
        await fulfillJson(route, wirePage([]));
        return;
      case "GET /api/v1/health":
        await fulfillJson(route, {
          time: new Date().toISOString(),
          severity: "ok",
          server_version: "0.0.0-e2e",
          sections: [],
        });
        return;
      default:
        await fulfillJson(
          route,
          { message: `Unexpected shell request: ${key}` },
          500,
        );
    }
  });
}
