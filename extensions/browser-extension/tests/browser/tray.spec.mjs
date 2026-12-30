// Built tray UI against synthetic owner IPC. Native clipboard, dialogs and vault
// cryptography remain covered at their native and CLI boundaries.
import { test, expect } from "@playwright/test";
import { readFile, readdir } from "node:fs/promises";

const html = await readFile(new URL("../../../wispkey-tray/ui-dist/index.html", import.meta.url), "utf8");
const scope = "synthetic-project";

async function fixture(page, view = "intake", options = {}) {
  await page.addInitScript(({ view, options }) => {
    window.__WISPKEY_VIEW = view;
    window.__wispkeyPreload = options.preload === true;
    window.calls = [];
    window.heldReplies = [];
    window.releaseReply = (method, index = 0) => {
      const matches = window.heldReplies.filter((reply) => reply.method === method);
      const reply = matches[index];
      if (!reply) throw new Error(`No held ${method} reply`);
      window.heldReplies.splice(window.heldReplies.indexOf(reply), 1);
      window.__wispkeyResolve(reply.id, reply.response);
    };
    window.fixtureRelay = options.relay || {};
    window.fixtureRuns = options.runs || [];
    window.fixtureSettings = { start_at_login: false, start_at_login_supported: options.autostartSupported === true,
      cloud_sync: { state: "signed_out" }, relay: { role: "owner", state: "connected" }, ...options.settings };
    window.fixtureUpdate = options.update || { phase: "current", version: null };
    window.fixtureState = {
      initialized: options.initialized !== false,
      session_active: !["unlock"].includes(view),
      active_project: "synthetic-project",
      approval_passphrase_set: window.fixtureRelay.status?.approval_passphrase_set ?? false,
      passphrase_unlock_enabled: false,
      ...options.status,
    };
    window.ipc = { postMessage(raw) {
      const request = JSON.parse(raw);
      window.calls.push(request);
      const { method } = request;
      let result = {};
      let error;
      if (method === "clipboard_import" && options.bareClipboard && !request.params.name) error = { code: "clipboard_name_required", message: "Name required" };
      else if (method === options.declineScan && !request.params.approval_passphrase && !request.params.master_password) {
        error = { code: "touch_id_declined", message: "Synthetic scan declined" };
      } else if (method === options.failMethod) error = { code: "refused", message: "Synthetic owner refusal" };
      else if (method === "status") result = { ...window.fixtureState };
      else if (method === "update_status") result = { ...window.fixtureUpdate };
      else if (method === "update_download") {
        window.fixtureUpdate.phase = "downloading";
        result = { started: true };
      }
      else if (method === "update_install") result = { started: true };
      else if (["unlock", "unlock_touch_id", "unlock_passphrase", "initialize"].includes(method)) {
        window.fixtureState.initialized = true;
        window.fixtureState.session_active = true;
        result = { initialized: true, session_active: true };
      } else if (method === "lock") {
        window.fixtureState.session_active = false;
        result = { session_active: false };
      } else if (method === "list_projects") result = { projects: options.projects || [{ name: "synthetic-project", active: true }] };
      else if (method === "list_partitions") result = { partitions: [{ name: "default" }] };
      else if (method === "list_credentials") result = { credentials: (options.credentials || []).filter((credential) => request.params.all_projects || credential.project === request.params.project) };
      else if (method === "history_list" || method === "history_trash") result = { items: [
        { item_id: "item", project: request.params.project, partition: "default", name: "synthetic-key",
          review: "review", can_restore: true, trashed: method === "history_trash",
          revisions: [{ id: "revision", position: 1, recorded_at: "2026-01-02T00:00:00Z",
            action: method === "history_trash" ? "trash" : "edit" }] },
      ] };
      else if (method === "history_restore" || method === "history_purge") result = { ok: true };
      else if (method === "change_access_ring" && options.ringReplies) {
        const reply = options.ringReplies.shift();
        ({ result, error } = reply);
        if (reply.inventory) options.credentials = reply.inventory;
        else if (result?.access_ring === request.params.ring) {
          const credential = options.credentials.find((item) => item.id === request.params.review.id);
          credential.access_ring = result.access_ring;
        }
      }
      else if (method === "get_settings") result = { ...window.fixtureSettings };
      else if (method === "trusted_devices" && request.params.command?.action === "list") result = { devices: options.devices };
      else if (method === "set_settings") {
        if ("start_at_login" in request.params) window.fixtureSettings.start_at_login = request.params.start_at_login;
        if ("relay_enabled" in request.params) window.fixtureSettings.relay.enabled = request.params.relay_enabled;
        result = { ...window.fixtureSettings };
      } else if (method.startsWith("cloud_sync_")) {
        window.fixtureSettings.cloud_sync = { state: method === "cloud_sync_sign_in" ? "signing_in" : "signed_out" };
        result = { accepted: true };
      } else if (method === "enable_touch_id" || method === "enroll_touch_id" || method === "disable_touch_id") {
        window.fixtureState.touch_id_enabled = method !== "disable_touch_id";
        if (method === "enable_touch_id") window.fixtureState.session_active = true;
        result = { session_active: true };
      }
      else if (method === "resize_window" && options.fitWindow) void window.fitFixtureWindow(request.params.height);
      else if (method === "choose_import_files") result = { paths: ["/synthetic/project/.env"], cancelled: false };
      else if (method === "choose_import_directory") result = { paths: ["/synthetic/project"], cancelled: options.cancelPicker === true };
      else if (method === "clipboard_import" || method === "import_preview") result = {
        plan_id: "synthetic-plan", items: [{ id: "synthetic-item", key: "API_KEY", name: "default-api-key", type: "api_key", source: ".env", environment: request.params.environment || "default", conflict: options.conflict === true || options.scopeConflict === true, conflict_status: options.scopeConflict ? "scope_conflict" : options.conflict ? "different" : "new", needs_hosts: true, tokenizable: true }, ...(options.mixedImport ? [{ id: "synthetic-db-item", key: "DATABASE_URL", name: "default-database-url", type: "api_key", source: ".env", environment: request.params.environment || (options.mixedEnvironments ? "synthetic-secondary" : "default"), conflict: false, conflict_status: "new", needs_hosts: false, tokenizable: false }] : [])], warnings: [],
      };
      else if (method === "import_commit") result = { imported: 1, reused: 0, skipped: 0, credentials: [], files: [{ path: ".env", status: options.sourceFailure ? "failed" : request.params.rewrite_http ? "updated" : "unchanged", ...(options.sourceFailure ? { message: "Synthetic source is read-only" } : {}) }] };
      else if (method === "copy_token") result = { copied: true };
      else if (method === "critical_secret") result = { cancelled: true };
      else if (method === "agent_run_list") result = { runs: window.fixtureRuns };
      else if (method === "agent_run_decide" || method === "agent_run_revoke") {
        const run = window.fixtureRuns.find((item) => item.id === request.params.id);
        if (!run) error = { code: "not_found", message: "Run no longer pending" };
        else if (method === "agent_run_revoke") {
          run.state = "revoked";
          result = { ...run };
        } else {
          window.fixtureState.agent_run_attention_id = null;
          const allow = request.params.decision === "allow";
          result = { id: run.id, state: allow ? "starting" : "denied" };
          if (allow) run.state = "active";
          else window.fixtureRuns = window.fixtureRuns.filter((other) => other.id !== run.id);
        }
      }
      else if (method === "relay_status" && window.fixtureRelay.statusError) error = window.fixtureRelay.statusError;
      else if (method === "relay_status") result = window.fixtureRelay.status;
      else if (method === "relay_list_approvals") result = { approvals: window.fixtureRelay.approvals || [], unavailable: window.fixtureRelay.unavailable || [] };
      else if (method === "relay_owner_sign_in" && window.fixtureRelay.signInError) {
        window.fixtureRelay.statusError = window.fixtureRelay.signInError;
        result = { accepted: true };
      }
      else if (method.startsWith("relay_")) result = { accepted: true };
      else if (method === "change_master_password") {
        if (options.passwordChangeError) error = options.passwordChangeError;
        else if (options.passwordChangeResult) result = options.passwordChangeResult;
        else {
          window.fixtureState.session_active = options.passwordChangeSession !== false;
          result = { session_active: window.fixtureState.session_active, protector_cleared: true };
        }
      }
      const response = error ? { ok: false, error } : { ok: true, result };
      if (options.holdMethods?.includes(method)) window.heldReplies.push({ method, id: request.id, response });
      else queueMicrotask(() => window.__wispkeyResolve(request.id, response));
    } };
  }, { view, options });
  const origin = options.insecureOrigin ? "http://tray.test" : "https://tray.test";
  await page.route(`${origin}/**`, (route) => route.fulfill({ contentType: "text/html", body: html.replaceAll("WISPKEY_INITIAL_VIEW", view) }));
  await page.goto(`${origin}/`);
}

async function operations(page, method) {
  return page.evaluate((method) => window.calls.filter((call) => call.method === method), method);
}

const confirmation = (page) => page.getByRole("region", { name: /^(Confirm request|Unlock vault)$/ });
const phraseInput = (page) => confirmation(page).getByLabel("Approval passphrase", { exact: true });
const approvalButton = (page) => confirmation(page).getByRole("button", { name: "Approve", exact: true });

const runFixture = () => ({
  id: "14d93c3a-c265-4e19-a108-0d82fa270a1d", state: "pending", runner: "DEV-3", runner_id: "synthetic-runner",
  project: "WispKey", partition: "docs", bundle: "Docs", alternative: "read", method: "GET",
  origin: "https://api.example.test", expires: Math.floor(Date.now() / 1000) + 900,
});

test("agent run review, active grant and revocation use only the reviewed ID", async ({ page }) => {
  const run = runFixture();
  await page.setViewportSize({ width: 460, height: 370 });
  await page.exposeFunction("fitFixtureWindow", (height) => page.setViewportSize({ width: 460, height }));
  await fixture(page, "intake", { fitWindow: true, runs: [run],
    status: { capabilities: ["agent_runs"], approval_passphrase_set: true, agent_run_attention_id: run.id } });
  const fits = () => page.locator(".content:visible").evaluate((node) =>
    node.scrollWidth <= node.clientWidth && node.scrollHeight <= node.clientHeight);
  await expect(page.getByRole("heading", { name: "Allow agent run?" })).toBeVisible();
  for (const text of ["Docs", "read", "WispKey", "docs", "GET", "DEV-3", run.origin]) {
    await expect(page.locator(".metadata")).toContainText(text);
  }
  await expect.poll(fits).toBe(true);
  await page.getByRole("button", { name: "Allow this run" }).click();
  await phraseInput(page).fill("synthetic-approval");
  await expect.poll(fits).toBe(true);
  await approvalButton(page).click();
  await expect(page.getByRole("heading", { name: "Agent run active" })).toBeVisible();
  await expect.poll(fits).toBe(true);
  expect((await operations(page, "agent_run_decide")).map((entry) => entry.params))
    .toEqual([{ id: run.id, decision: "allow", approval_passphrase: "synthetic-approval" }]);
  await expect(page.getByLabel("Approval passphrase")).toHaveCount(0);
  await page.getByRole("button", { name: "Revoke run" }).click();
  await expect(page.getByRole("heading", { name: "Agent run revoked" })).toBeVisible();
  await expect.poll(fits).toBe(true);
  await expect(page.getByRole("button", { name: "Revoke run" })).toHaveCount(0);
  expect((await operations(page, "agent_run_revoke")).map((entry) => entry.params)).toEqual([{ id: run.id }]);
  await page.getByRole("button", { name: "Close", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Agent runs" })).toBeVisible();
  await expect.poll(() => page.viewportSize().height).toBe(370);
  for (const method of ["agent_run_request", "agent_run_collect"]) expect(await operations(page, method)).toEqual([]);
});

test("agent run review waits for Touch ID and sends only the reviewed ID", async ({ page }) => {
  const run = runFixture();
  await fixture(page, "settings", { runs: [run], holdMethods: ["agent_run_decide"],
    status: { capabilities: ["agent_runs"], touch_id_enabled: true, touch_id_supported: true, touch_id_available: false } });
  await page.getByRole("button", { name: "Open agent runs" }).click();
  await page.getByRole("button", { name: /Docs.*Review/ }).click();
  await page.getByRole("button", { name: "Allow this run" }).click();
  await expect(page.getByRole("heading", { name: "Waiting for Touch ID" })).toBeFocused();
  await expect(page.getByRole("status")).toContainText(run.origin);
  await expect(page.locator('input[type="password"]:visible')).toHaveCount(0);
  await page.evaluate(() => window.releaseReply("agent_run_decide"));
  await expect(page.getByRole("heading", { name: "Agent run active" })).toBeVisible();
  expect((await operations(page, "agent_run_decide")).map((entry) => entry.params))
    .toEqual([{ id: run.id, decision: "allow" }]);
});

test("a denied run sends no passphrase or grant and does not select a different run", async ({ page }) => {
  const run = runFixture();
  await fixture(page, "intake", { runs: [run, { ...run, id: "another", bundle: "Second" }],
    status: { capabilities: ["agent_runs"], approval_passphrase_set: true, agent_run_attention_id: run.id } });
  await page.getByRole("button", { name: "Allow this run" }).click();
  await phraseInput(page).fill("discard-me");
  await page.keyboard.press("Escape");
  await expect(confirmation(page)).toHaveCount(0);
  await page.getByRole("button", { name: "Deny" }).click();
  await expect(page.getByText("Agent run denied.")).toBeVisible();
  expect((await operations(page, "agent_run_decide")).map((entry) => entry.params))
    .toEqual([{ id: run.id, decision: "deny" }]);
  await page.getByRole("button", { name: /Second.*Review/ }).click();
  await page.getByRole("button", { name: "Allow this run" }).click();
  await expect(phraseInput(page)).toHaveValue("");
  await page.evaluate(() => window.__wispkeyBlur());
  await expect(page.getByLabel("Approval passphrase")).toHaveCount(0);
  await expect(page.getByText(run.origin)).toHaveCount(0);
});

test("a withdrawn run clears the open confirmation without approving", async ({ page }) => {
  await page.clock.install();
  const run = runFixture();
  await fixture(page, "intake", { runs: [run], status: { capabilities: ["agent_runs"], agent_run_attention_id: run.id } });
  await page.getByRole("button", { name: "Allow this run" }).click();
  const password = confirmation(page).getByLabel("Master password");
  await password.fill("synthetic-unsent");
  await page.clock.runFor(2100);
  await expect(password).toHaveValue("synthetic-unsent");
  await page.evaluate(() => { window.fixtureRuns = []; window.fixtureState.agent_run_attention_id = null; });
  await page.clock.runFor(2100);
  await expect(confirmation(page)).toHaveCount(0);
  await expect(page.getByText(run.origin)).toHaveCount(0);
  expect(await operations(page, "agent_run_decide")).toHaveLength(0);
});

test("an expired run closes confirmation even when the next list is delayed", async ({ page }) => {
  await page.clock.install();
  const run = { ...runFixture(), expires: Math.floor(Date.now() / 1000) + 60 };
  await fixture(page, "intake", { runs: [run], holdMethods: ["agent_run_list"],
    status: { capabilities: ["agent_runs"], agent_run_attention_id: run.id } });
  await expect.poll(async () => (await operations(page, "agent_run_list")).length).toBe(1);
  await page.evaluate(() => window.releaseReply("agent_run_list"));
  await page.getByRole("button", { name: "Allow this run" }).click();
  await confirmation(page).getByLabel("Master password").fill("synthetic-unsent");
  await page.clock.fastForward(61000);
  await expect(confirmation(page)).toHaveCount(0);
  expect(await operations(page, "agent_run_decide")).toHaveLength(0);
});

test("a stale decision cannot restore run details after the vault locks", async ({ page }) => {
  const run = runFixture();
  await fixture(page, "intake", { runs: [run], holdMethods: ["agent_run_decide"],
    status: { capabilities: ["agent_runs"], approval_passphrase_set: true, agent_run_attention_id: run.id } });
  await page.getByRole("button", { name: "Allow this run" }).click();
  await phraseInput(page).fill("synthetic-approval");
  await approvalButton(page).click();
  await expect(phraseInput(page)).toHaveCount(0);
  await expect.poll(async () => (await operations(page, "agent_run_decide")).length).toBe(1);
  await page.evaluate(() => { window.fixtureState.session_active = false; });
  await expect(page.getByRole("button", { name: "Unlock", exact: true })).toBeVisible();
  await page.evaluate(() => window.releaseReply("agent_run_decide"));
  await expect(page.getByText(run.origin)).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Revoke run" })).toHaveCount(0);
});

test("an ambiguous agent run list offers no approval", async ({ page }) => {
  const run = runFixture();
  await fixture(page, "intake", { runs: [run, { ...run, method: "DELETE" }],
    status: { capabilities: ["agent_runs"], agent_run_attention_id: run.id } });
  await expect(page.getByRole("alert")).toHaveText("Invalid agent run list");
  await expect(page.getByRole("button", { name: "Allow this run" })).toHaveCount(0);
  expect(await operations(page, "agent_run_decide")).toEqual([]);
});

async function completeManual(page) {
  await page.getByLabel("Name", { exact: true }).fill("synthetic-key");
  await page.getByLabel("Allowed hosts", { exact: true }).fill("api.example.test");
  await page.getByLabel("Secret", { exact: true }).fill("synthetic-secret");
  await expect(page.getByLabel("Partition", { exact: true })).toHaveValue("default");
}

test("embedded dark popout bootstraps without external assets or account routes", async ({ page }) => {
  const requests = [];
  const errors = [];
  page.on("request", (request) => requests.push(request.url()));
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("**/*", (route) => route.abort());
  await fixture(page);
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
  await expect(page.locator("script[src], link[rel=stylesheet], link[rel=modulepreload]")).toHaveCount(0);
  expect(await readdir(new URL("../../../wispkey-tray/ui-dist/", import.meta.url))).toEqual(["index.html"]);
  expect(requests).toEqual(["https://tray.test/"]);
  expect(errors).toEqual([]);
  await expect(page.locator("main")).toHaveCSS("width", "460px");
  await expect(page.getByRole("button", { name: "Navigation", exact: true })).toHaveCount(0);
  await expect(page.locator("header").getByRole("button", { name: "Add credential", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Credentials", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Credentials" })).toBeVisible();
  await page.getByRole("button", { name: "Intake", exact: true }).click();
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect.poll(async () => (await operations(page, "close_window")).length).toBe(1);
  await expect(page.getByRole("button", { name: /Cloud|Sync|Services|Account|Theme/i })).toHaveCount(0);
});

test("the fitted tray keeps its frame across navigation", async ({ page }) => {
  await page.setViewportSize({ width: 460, height: 300 });
  await page.exposeFunction("fitFixtureWindow", (height) => page.setViewportSize({ width: 460, height }));
  await fixture(page, "intake", { fitWindow: true });
  const aligned = () => page.evaluate(() => {
    const content = document.querySelector(".content");
    return [document.querySelector("main").getBoundingClientRect().bottom - window.innerHeight,
      content.scrollHeight - content.clientHeight];
  });
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
  await expect.poll(aligned).toEqual([0, 0]);
  await expect.poll(() => page.viewportSize().height).toBe(370);
  expect(await page.locator(".dropzone").boundingBox()).toMatchObject({ width: 424, height: 294 });
  const intakeHeight = page.viewportSize().height;
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Settings", exact: true })).toBeVisible();
  await expect.poll(async () => (await aligned())[0]).toBe(0);
  expect(page.viewportSize().height).toBe(370);
  await page.getByRole("button", { name: "Intake", exact: true }).click();
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
  await expect.poll(() => page.viewportSize().height).toBe(intakeHeight);
  await expect.poll(aligned).toEqual([0, 0]);
});

test("a refused lock clears trusted device details and returns to intake", async ({ page }) => {
  await fixture(page, "settings", {
    settings: { trusted_devices: true, cloud_sync: { state: "signed_in" } },
    devices: [{ id: "test-peer", state: "pending", expires: Date.now() + 60_000,
      scope: { label: "Synthetic peer", project: scope, partition: "default", permissions: { use: true } } }],
    failMethod: "lock",
  });
  await page.getByRole("button", { name: "Manage trusted devices" }).click();
  await page.getByRole("button", { name: "Choose access" }).click();
  await page.getByLabel("Code shown on the requesting device").fill("0000");
  await page.getByRole("button", { name: "Back", exact: true }).click();
  await page.getByRole("button", { name: "Choose access" }).click();
  await expect(page.getByLabel("Code shown on the requesting device")).toHaveValue("");
  await expect(page.getByText("Synthetic peer")).toBeVisible();
  await page.getByRole("button", { name: "Lock vault" }).click();
  await expect(page.getByRole("alert")).toHaveText("Synthetic owner refusal");
  await expect(page.getByText("Synthetic peer")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
});

for (const [state, action] of [["prepared", "Cancel setup for automatic sync"], ["pending", "Turn off automatic sync"]]) {
  test(`${action} needs a fresh owner status and leaves Cloud signed in`, async ({ page }) => {
    const automatic = { enabled: state === "pending", state, project: scope, partition: "default" };
    await fixture(page, "settings", {
      settings: { cloud_sync: { state: "signed_in", automatic } }, holdMethods: ["set_settings"],
    });
    const stop = page.getByRole("button", { name: action });
    await expect(page.getByText(`${scope} / default`, { exact: true })).toBeVisible();
    await stop.click();
    await expect(stop).toBeDisabled();
    await page.evaluate(() => window.releaseReply("set_settings"));
    await expect(page.getByRole("alert")).toHaveText("Could not confirm the setting");
    await stop.click();
    await expect(stop).toBeDisabled();
    await page.evaluate(() => {
      delete window.fixtureSettings.cloud_sync.automatic;
      window.releaseReply("set_settings");
    });
    await expect(stop).toHaveCount(0);
    await expect(page.getByRole("alert")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Sign out of Cloud Sync" })).toBeVisible();
    expect((await operations(page, "set_settings")).map((call) => call.params))
      .toEqual([{ automatic_sync: false }, { automatic_sync: false }]);
  });
}

test("changing Start at login saves once and shows the owner setting when reopened", async ({ page }) => {
  await fixture(page, "settings", { autostartSupported: true, holdMethods: ["set_settings"] });
  const setting = page.getByRole("switch", { name: "Start at login" });
  await setting.click();
  await expect.poll(async () => (await operations(page, "set_settings")).map((call) => call.params)).toEqual([{ start_at_login: true }]);
  await expect(setting).toBeDisabled();
  await page.getByRole("button", { name: "Intake", exact: true }).click();
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await expect(setting).toBeDisabled();
  await page.evaluate(() => window.releaseReply("set_settings"));
  await expect(setting).toBeChecked();
  await expect(setting).toBeEnabled();
  await expect(page.getByRole("button", { name: /^(Back|Save)$/ })).toHaveCount(0);
});

test("a refused Start at login change restores the switch and reports the error", async ({ page }) => {
  await fixture(page, "settings", { autostartSupported: true, failMethod: "set_settings" });
  const setting = page.getByRole("switch", { name: "Start at login" });
  await setting.click();
  await expect(page.getByRole("alert")).toHaveText("Synthetic owner refusal");
  await expect(setting).not.toBeChecked();
  await expect(setting).toBeEnabled();
});

test("Start at login on macOS stays off and says what an unsupported install needs", async ({ page }) => {
  await fixture(page, "settings");
  await page.evaluate(() => { window.fixtureSettings.platform = "macos"; });
  await page.getByRole("button", { name: "Intake", exact: true }).click();
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await expect(page.getByText("Needs an installed desktop release and the default vault.")).toBeVisible();
  const setting = page.getByRole("switch", { name: "Start at login" });
  await expect(setting).toBeDisabled();
  await expect(setting).not.toBeChecked();
});

test("embedded vault unlock works without a secure web origin", async ({ page }) => {
  await fixture(page, "unlock", { insecureOrigin: true });
  expect(await page.evaluate(() => window.isSecureContext)).toBe(false);
  await page.getByLabel("Master password", { exact: true }).fill("synthetic-master-password");
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(page.getByRole("button", { name: "Lock vault", exact: true })).toBeVisible();
  expect(await operations(page, "unlock")).toHaveLength(1);
});

test("the preloaded tray waits for its first open before asking for vault state", async ({ page }) => {
  await fixture(page, "intake", { preload: true });
  await expect(page.locator("#app")).toBeEmpty();
  expect(await operations(page, "status")).toHaveLength(0);
  await page.evaluate(() => {
    window.__wispkeyOpened = true;
    window.dispatchEvent(new Event("wispkey-open"));
    window.dispatchEvent(new Event("wispkey-open"));
  });
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
  await expect(page.locator("main")).toHaveCount(1);
  expect(await operations(page, "status")).toHaveLength(1);
});

const touchLocked = { session_active: false, touch_id_supported: true, touch_id_available: true, touch_id_enabled: true };

// Matches the native tray, which repeats a request after the page loads.
async function requestUnlock(page, number) {
  await page.evaluate((number) => {
    for (let delivery = 0; delivery < 2; delivery += 1) {
      window.__wispkeyUnlockRequest = number;
      window.dispatchEvent(new Event("wispkey-unlock"));
    }
  }, number);
}

test("a command's unlock request starts enabled Touch ID once and closes after success", async ({ page }) => {
  await fixture(page, "intake", { preload: true, status: touchLocked });
  await requestUnlock(page, 1);
  await page.evaluate(() => {
    window.__wispkeyOpened = true;
    window.dispatchEvent(new Event("wispkey-open"));
  });
  await expect.poll(async () => (await operations(page, "close_window")).length).toBe(1);
  await requestUnlock(page, 1);
  expect(await operations(page, "unlock_touch_id")).toHaveLength(1);
});

test("declining Touch ID offers master unlock once per command when passphrase unlock is off", async ({ page }) => {
  await page.clock.install();
  await fixture(page, "intake", { preload: true, status: { ...touchLocked, approval_passphrase_set: true }, declineScan: "unlock_touch_id" });
  await requestUnlock(page, 1);
  await page.evaluate(() => window.dispatchEvent(new Event("wispkey-open")));
  const master = confirmation(page).getByLabel("Master password", { exact: true });
  await expect(master).toBeFocused();
  await expect(phraseInput(page)).toHaveCount(0);
  await requestUnlock(page, 1);
  await page.clock.runFor(10000);
  expect(await operations(page, "unlock_touch_id")).toHaveLength(1);
  await confirmation(page).getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("button", { name: "Unlock with Touch ID" })).toBeEnabled();
  await requestUnlock(page, 2);
  await expect.poll(async () => (await operations(page, "unlock_touch_id")).length).toBe(2);
  await master.fill("synthetic-master-password");
  await confirmation(page).getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(page.getByRole("button", { name: "Lock vault", exact: true })).toBeVisible();
  expect(await operations(page, "unlock_passphrase")).toHaveLength(0);
});

test("opening a locked tray offers the enrolled phrase after Touch ID and clears it on switching", async ({ page }) => {
  await fixture(page, "intake", { status: { ...touchLocked, passphrase_unlock_enabled: true }, declineScan: "unlock_touch_id" });
  await expect(phraseInput(page)).toBeFocused();
  expect(await operations(page, "unlock_touch_id")).toHaveLength(1);
  await phraseInput(page).fill("synthetic-discard");
  await confirmation(page).getByRole("button", { name: "Use master password" }).click();
  const master = confirmation(page).getByLabel("Master password");
  await expect(master).toBeFocused();
  await expect(master).toHaveValue("");
  await page.keyboard.press("Escape");
  await expect(confirmation(page)).toHaveCount(0);
  for (const method of ["unlock_passphrase", "unlock"]) expect(await operations(page, method)).toHaveLength(0);
});

test("without Touch ID the enrolled unlock phrase is sent only to its own method", async ({ page }) => {
  await fixture(page, "unlock", { status: { passphrase_unlock_enabled: true } });
  await phraseInput(page).fill("synthetic-enabled-phrase");
  await confirmation(page).getByRole("button", { name: "Unlock" }).click();
  await expect(page.getByRole("button", { name: "Lock vault" })).toBeVisible();
  expect((await operations(page, "unlock_passphrase")).map((call) => call.params))
    .toEqual([{ approval_passphrase: "synthetic-enabled-phrase" }]);
  for (const method of ["unlock", "unlock_touch_id"]) expect(await operations(page, method)).toHaveLength(0);
});

for (const [state, change] of [["is not enabled", { touch_id_enabled: false }], ["is unavailable", { touch_id_available: false }]]) {
  test(`an unlock request shows the password form when Touch ID ${state}`, async ({ page }) => {
    await fixture(page, "settings", { status: { ...touchLocked, ...change } });
    await requestUnlock(page, 1);
    await expect(page.getByLabel("Master password", { exact: true })).toBeVisible();
    for (const method of ["unlock_touch_id", "enable_touch_id", "enroll_touch_id"]) expect(await operations(page, method)).toHaveLength(0);
  });
}

test("locking an open tray never immediately unlocks it again", async ({ page }) => {
  await page.clock.install();
  await fixture(page, "intake", { status: { ...touchLocked, session_active: true } });
  await page.getByRole("button", { name: "Lock vault", exact: true }).click();
  await expect(page.getByRole("button", { name: "Unlock with Touch ID", exact: true })).toBeVisible();
  await page.clock.runFor(10000);
  expect(await operations(page, "unlock_touch_id")).toHaveLength(0);
});

test("dropzone reveals integrated actions for keyboard and hover without changing height", async ({ page }) => {
  await fixture(page);
  const zone = page.locator(".dropzone");
  const before = await zone.boundingBox();
  await page.getByRole("button", { name: "Choose files to import" }).focus();
  await page.keyboard.press("Tab");
  await expect(page.getByRole("button", { name: "Clipboard import", exact: true })).toBeFocused();
  await expect(page.getByRole("button", { name: "Import project", exact: true })).toBeVisible();
  await zone.hover();
  expect((await zone.boundingBox()).height).toBe(before.height);
  await expect(page.getByRole("button", { name: "More", exact: true })).toHaveCount(0);
});

test("unlock stays inside the masked field and clears a refused password", async ({ page }) => {
  await fixture(page, "unlock", { failMethod: "unlock" });
  const field = page.getByLabel("Master password", { exact: true });
  await field.fill("synthetic-master-password");
  await page.getByRole("switch", { name: "Remember this device", exact: true }).check();
  await expect(field).toHaveAttribute("type", "password");
  await expect(page.locator(".password-input").getByRole("button", { name: "Unlock", exact: true })).toBeVisible();
  await field.press("Enter");
  await expect(page.getByRole("alert")).toHaveText("Synthetic owner refusal");
  await expect(field).toHaveValue("");
  expect((await operations(page, "unlock"))[0].params).toEqual({ password: "synthetic-master-password", remember: true });
  await expect(page.getByRole("navigation")).toHaveCount(0);
});

test("vault setup masks both passwords with the same size and spacing", async ({ page }) => {
  await fixture(page, "unlock", { initialized: false });
  const master = page.getByLabel("Master password", { exact: true });
  const confirmation = page.getByLabel("Confirm password", { exact: true });
  for (const field of [master, confirmation]) {
    await field.fill("synthetic-password");
    await expect(field).toHaveAttribute("type", "password");
    await expect(field).toHaveCSS("font-size", "16px");
    await expect(field).toHaveCSS("letter-spacing", "2.4px");
  }
  await page.getByRole("button", { name: "Show password" }).click();
  await expect(master).toHaveAttribute("type", "text");
  await expect(confirmation).toHaveAttribute("type", "password");
});

test("first vault requires matching confirmation and an explicit create action", async ({ page }) => {
  await fixture(page, "unlock", { initialized: false });
  await expect(page.getByRole("button", { name: "Create vault" })).toBeVisible();
  expect(await operations(page, "initialize")).toHaveLength(0);
  await page.getByLabel("Master password", { exact: true }).fill("synthetic-master-password");
  await page.getByLabel("Confirm password", { exact: true }).fill("synthetic-other-password");
  await page.getByRole("button", { name: "Create vault" }).click();
  await expect(page.getByRole("alert")).toHaveText("Passwords must match");
  expect(await operations(page, "initialize")).toHaveLength(0);
  await page.getByLabel("Master password", { exact: true }).fill("synthetic-master-password");
  await page.getByLabel("Confirm password", { exact: true }).fill("synthetic-master-password");
  await page.getByRole("button", { name: "Create vault" }).click();
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
  expect((await operations(page, "initialize"))[0].params).toEqual({ password: "synthetic-master-password", password_confirmation: "synthetic-master-password" });
});

for (const transport of ["missing", "throws"]) {
  test(`unlock clears entered password when IPC ${transport}`, async ({ page }) => {
    await fixture(page, "unlock");
    await page.getByLabel("Master password", { exact: true }).fill("synthetic-master-password");
    await page.evaluate((transport) => {
      window.fixtureTransport = window.ipc;
      window.ipc = transport === "missing" ? undefined : { postMessage() { throw new Error("Synthetic disconnected transport"); } };
    }, transport);
    await page.getByRole("button", { name: "Unlock", exact: true }).click();
    await expect(page.getByRole("alert")).toHaveText("IPC unavailable");
    await expect(page.getByLabel("Master password", { exact: true })).toHaveValue("");
    await page.evaluate(() => { window.ipc = window.fixtureTransport; delete window.fixtureTransport; });
    await page.getByLabel("Master password", { exact: true }).fill("synthetic-master-password");
    await page.getByRole("button", { name: "Unlock", exact: true }).click();
    await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
  });
}

for (const refused of [false, true]) {
  test(`manual save reviews destination and clears secrets on ${refused ? "refusal" : "success"}`, async ({ page }) => {
    await fixture(page, "add", { failMethod: refused ? "add_credential" : undefined });
    await completeManual(page);
    await page.getByRole("button", { name: "Show secret" }).click();
    await expect(page.getByLabel("Secret", { exact: true })).toHaveAttribute("type", "text");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    expect(await operations(page, "add_credential")).toHaveLength(0);
    const destination = page.getByRole("checkbox", { name: /^Save to/ });
    await destination.check();
    await page.getByLabel("Partition", { exact: true }).fill("synthetic-environment");
    await expect(destination).not.toBeChecked();
    await destination.check();
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(page.getByText(refused ? "Synthetic owner refusal" : "Saved", { exact: true })).toBeVisible();
    await expect(page.getByLabel("Secret", { exact: true })).toHaveValue("");
    await expect(page.getByLabel("Secret", { exact: true })).toHaveAttribute("type", "password");
    await expect(destination).not.toBeChecked();
    const [request] = await operations(page, "add_credential");
    expect(request.params).toMatchObject({ name: "synthetic-key", value: "synthetic-secret", project: scope, partition: "synthetic-environment", hosts: "api.example.test", destination_confirmed: true });
  });
}

test("OVH template sends all three secrets in one reviewed request", async ({ page }) => {
  await fixture(page, "add");
  await page.getByLabel("Entry", { exact: true }).selectOption("ovh_api");
  await page.getByLabel("Name prefix", { exact: true }).fill("synthetic-ovh");
  await page.getByLabel("Allowed hosts", { exact: true }).fill("api.example.test");
  await page.getByLabel("Application key", { exact: true }).fill("synthetic-application-key");
  await page.getByLabel("Application secret", { exact: true }).fill("synthetic-application-secret");
  await page.getByLabel("Consumer key", { exact: true }).fill("synthetic-consumer-key");
  await page.getByRole("checkbox", { name: /^Save to/ }).check();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("Saved");
  const [request] = await operations(page, "add_template");
  expect(request.params).toMatchObject({ template: "ovh_api", application_key: "synthetic-application-key", application_secret: "synthetic-application-secret", consumer_key: "synthetic-consumer-key", project: scope, partition: "default", destination_confirmed: true });
  await expect(page.getByLabel("Application secret", { exact: true })).toHaveValue("");
});

test("generated login requires current destination review and receives no secret", async ({ page }) => {
  await fixture(page, "login");
  await page.getByLabel("Name", { exact: true }).fill("synthetic-login");
  await page.getByLabel("Username or email").fill("synthetic@example.test");
  await page.getByLabel("Website URL (HTTPS)", { exact: true }).fill("https://example.test");
  await page.getByRole("button", { name: "Generate and save" }).click();
  expect(await operations(page, "generate_login")).toHaveLength(0);
  const destination = page.getByRole("checkbox", { name: /^Save to/ });
  await destination.check();
  await page.getByLabel("Project", { exact: true }).fill("synthetic-other-project");
  await expect(destination).not.toBeChecked();
  await expect(page.getByLabel("Partition", { exact: true })).toHaveValue("default");
  await destination.check();
  await page.getByRole("button", { name: "Generate and save" }).click();
  await expect(page.getByRole("status")).toHaveText("Login saved");
  expect((await operations(page, "generate_login"))[0].params).toEqual({ name: "synthetic-login", username: "synthetic@example.test", url: "https://example.test", project: "synthetic-other-project", partition: "default", destination_confirmed: true });
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
});

for (const source of ["clipboard", "project"]) {
  test(`${source} import reviews metadata and defaults to store only`, async ({ page }) => {
    await fixture(page);
    await page.getByRole("button", { name: "Choose files to import" }).focus();
    await page.getByRole("button", { name: source === "clipboard" ? "Clipboard import" : "Import project", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Review import" })).toBeVisible();
    if (source === "project") expect((await operations(page, "import_preview"))[0].params).toEqual({ directory: "/synthetic/project", project: scope });
    else expect((await operations(page, "clipboard_import"))[0].params).toEqual({ project: scope });
    await expect(page.getByRole("button", { name: "Store only", exact: true })).toHaveAttribute("aria-pressed", "true");
    await expect(page.getByRole("button", { name: "Import 1", exact: true })).toBeDisabled();
    await page.getByLabel("Allowed hosts for API_KEY").fill("api.example.test");
    await page.getByRole("checkbox", { name: /^Save to/ }).check();
    await page.getByRole("button", { name: "Import 1", exact: true }).click();
    await expect(page.getByRole("heading", { name: "1 credential stored" })).toBeVisible();
    expect((await operations(page, "import_commit"))[0].params).toEqual({ plan_id: "synthetic-plan", project: scope, environment: "default", items: [{ id: "synthetic-item", selected: true, hosts: "api.example.test", action: "keep", environment: "default" }], rewrite_http: false, destination_confirmed: true });
    await expect(page.getByText("Unchanged", { exact: true })).toBeVisible();
  });
}

test("conflict blocks import and source failure stays distinct from vault success", async ({ page }) => {
  await fixture(page, "intake", { conflict: true, sourceFailure: true });
  await page.getByRole("button", { name: "Choose files to import" }).click();
  await page.getByLabel("Allowed hosts for API_KEY").fill("api.example.test");
  await page.getByRole("checkbox", { name: /^Save to/ }).check();
  await expect(page.getByRole("button", { name: "Import 1", exact: true })).toBeDisabled();
  await page.getByRole("button", { name: "Keep stored", exact: true }).click();
  await expect(page.getByRole("button", { name: "Replace HTTP values with tokens" })).toBeDisabled();
  await page.getByRole("button", { name: "Replace", exact: true }).click();
  await page.getByRole("button", { name: "Replace HTTP values with tokens" }).click();
  await page.getByRole("button", { name: "Import 1", exact: true }).click();
  await expect(page.getByRole("heading", { name: "1 credential stored" })).toBeVisible();
  await expect(page.getByText("Not changed", { exact: true })).toBeVisible();
  await expect(page.getByText("Synthetic source is read-only", { exact: true })).toBeVisible();
  expect((await operations(page, "import_commit"))[0].params).toMatchObject({ rewrite_http: true, items: [{ id: "synthetic-item", selected: true, hosts: "api.example.test", action: "replace", environment: "default" }] });
});

test("cancelled native project picker starts no import", async ({ page }) => {
  await fixture(page, "intake", { cancelPicker: true });
  await page.getByRole("button", { name: "Choose files to import" }).focus();
  await page.getByRole("button", { name: "Import project", exact: true }).click();
  expect(await operations(page, "import_preview")).toHaveLength(0);
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
});

test("native blur and external vault lock clear private forms without list access while locked", async ({ page }) => {
  await page.clock.install();
  await fixture(page, "add");
  await completeManual(page);
  await page.evaluate(() => window.__wispkeyBlur());
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
  await page.getByRole("button", { name: "Choose files to import" }).focus();
  await page.getByRole("button", { name: "Add credential", exact: true }).click();
  await expect(page.getByLabel("Secret", { exact: true })).toHaveValue("");
  await completeManual(page);
  await page.evaluate(() => { window.fixtureState.session_active = false; });
  await page.clock.runFor(2100);
  await expect(page.getByLabel("Master password", { exact: true })).toHaveValue("");
  await expect(page.getByLabel("Secret", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Credentials", exact: true })).toHaveCount(0);
  expect(await operations(page, "list_credentials")).toHaveLength(0);
});

test("critical Reveal and Copy each request a separate native review without a webview secret", async ({ page }) => {
  const review = { id: "synthetic-id", name: "synthetic-key", project: scope, project_id: "scope-id",
    updated_at: "2026-01-01T00:00:00Z", access_ring: "critical" };
  await fixture(page, "list", { credentials: [{ ...review, type: "api_key", partition: "default", native_disclosure: true }] });
  await page.getByRole("button", { name: "Reveal secret for synthetic-key" }).click();
  await page.getByRole("button", { name: "Copy secret for synthetic-key" }).click();
  await expect.poll(async () => (await operations(page, "critical_secret")).map((call) => call.params))
    .toEqual([{ review, action: "reveal" }, { review, action: "copy" }]);
  await expect(page.getByRole("button", { name: "Copy token for synthetic-key" })).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  expect(await operations(page, "copy_token")).toHaveLength(0);
});

test("credential actions use native token copy and reviewed rotation and removal", async ({ page }) => {
  await fixture(page, "list", { credentials: [{ id: "synthetic-id", name: "synthetic-key", project: scope, partition: "default", type: "api_key", updated_at: "2026-01-01T00:00:00Z" }] });
  await expect(page.getByRole("button", { name: "Copy token for synthetic-key", exact: true })).toBeVisible();
  expect((await operations(page, "list_credentials"))[0].params).toEqual({ all_projects: true });
  await page.getByRole("button", { name: "By project", exact: true }).click();
  await expect.poll(async () => (await operations(page, "list_credentials")).length).toBe(2);
  expect((await operations(page, "list_credentials"))[1].params).toEqual({ project: scope });
  await page.getByRole("button", { name: "Copy token for synthetic-key", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("Token copied");
  expect((await operations(page, "copy_token"))[0].params).toEqual({ name: "synthetic-key", project: scope });
  await page.getByRole("button", { name: "Rotate token for synthetic-key", exact: true }).click();
  expect(await operations(page, "rotate_credential")).toHaveLength(0);
  await page.getByRole("button", { name: "Rotate token", exact: true }).click();
  expect((await operations(page, "rotate_credential"))[0].params).toEqual({ name: "synthetic-key", project: scope, destination_confirmed: true });
  await page.getByRole("button", { name: "Remove synthetic-key", exact: true }).click();
  expect(await operations(page, "remove_credential")).toHaveLength(0);
  await page.getByRole("button", { name: "Move to trash", exact: true }).click();
  expect((await operations(page, "remove_credential"))[0].params).toEqual({ name: "synthetic-key", project: scope, destination_confirmed: true });
});


test("history and trash require confirmation for the reviewed item", async ({ page }) => {
  await fixture(page, "list", { credentials: [{ id: "key", name: "synthetic-key", project: scope, partition: "default", type: "api_key" }] });
  const button = (name) => page.getByRole("button", { name, exact: true });
  await button(`History for synthetic-key in ${scope}`).click();
  await expect(page.getByLabel("Revision", { exact: true })).toBeVisible();
  await button("Restore").click();
  expect(await operations(page, "history_restore")).toHaveLength(0);
  await button("Confirm restore").click();
  const target = { item: "item", project: scope, review: "review", destination_confirmed: true };
  await expect.poll(async () => (await operations(page, "history_restore"))[0]?.params).toEqual({ ...target, revision: "revision" });
  await button("Trash").click();
  await button("Purge history").click();
  await expect(page.getByText(/Backups and external copies remain/)).toBeVisible();
  expect(await operations(page, "history_purge")).toHaveLength(0);
  await button("Delete permanently").click();
  await expect.poll(async () => (await operations(page, "history_purge"))[0]?.params).toEqual(target);
});

test("inventory project selection preserves the add and import destinations", async ({ page }) => {
  const otherProject = "synthetic-secondary-project";
  await fixture(page, "list", {
    projects: [{ name: scope, active: true }, { name: otherProject, active: false }],
    credentials: [
      { id: "synthetic-primary-id", name: "synthetic-primary-key", project: scope, partition: "default", type: "api_key" },
      { id: "synthetic-secondary-id", name: "synthetic-secondary-key", project: otherProject, partition: "default", type: "api_key" },
    ],
  });
  await page.getByRole("button", { name: "By project", exact: true }).click();
  await page.getByLabel("Project", { exact: true }).selectOption(otherProject);
  await expect(page.getByRole("button", { name: "Copy token for synthetic-secondary-key", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy token for synthetic-primary-key", exact: true })).toHaveCount(0);
  expect((await operations(page, "list_credentials")).at(-1).params).toEqual({ project: otherProject });

  await page.getByRole("button", { name: "Intake", exact: true }).click();
  await page.getByRole("button", { name: "Choose files to import" }).focus();
  await page.getByRole("button", { name: "Add credential", exact: true }).click();
  await expect(page.getByLabel("Project", { exact: true })).toHaveValue(scope);
  await completeManual(page);
  await page.getByRole("checkbox", { name: /^Save to/ }).check();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("Saved");
  expect((await operations(page, "add_credential"))[0].params).toMatchObject({ project: scope, partition: "default", destination_confirmed: true });

  await page.getByRole("button", { name: "Intake", exact: true }).click();
  await page.getByRole("button", { name: "Choose files to import" }).click();
  await expect(page.getByLabel("Project", { exact: true })).toHaveValue(scope);
  expect((await operations(page, "import_preview"))[0].params.project).toBe(scope);
  await page.getByLabel("Allowed hosts for API_KEY").fill("api.example.test");
  await page.getByRole("checkbox", { name: /^Save to/ }).check();
  await page.getByRole("button", { name: "Import 1", exact: true }).click();
  await expect(page.getByRole("heading", { name: "1 credential stored" })).toBeVisible();
  expect((await operations(page, "import_commit"))[0].params).toMatchObject({ project: scope, environment: "default", destination_confirmed: true });
});

test("bare clipboard imports request only an explicit name before metadata review", async ({ page }) => {
  await fixture(page, "intake", { bareClipboard: true });
  await page.getByRole("button", { name: "Choose files to import" }).focus();
  await page.getByRole("button", { name: "Clipboard import", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Clipboard import" })).toBeVisible();
  await page.getByLabel("Name", { exact: true }).fill("synthetic-clipboard-key");
  await page.getByRole("button", { name: "Import clipboard", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Review import" })).toBeVisible();
  expect((await operations(page, "clipboard_import")).map((call) => call.params)).toEqual([{ project: scope }, { project: scope, name: "synthetic-clipboard-key" }]);
});


test("changing an import destination refreshes the source plan before committing", async ({ page }) => {
  await fixture(page);
  await page.getByRole("button", { name: "Choose files to import" }).click();
  await page.getByLabel("Environment", { exact: true }).fill("synthetic-environment");
  await page.getByLabel("Environment", { exact: true }).press("Tab");
  await expect.poll(async () => (await operations(page, "import_preview")).length).toBe(2);
  await expect(page.getByLabel("Environment", { exact: true })).toHaveValue("synthetic-environment");
  await expect(page.getByRole("checkbox", { name: /^Save to/ })).not.toBeChecked();
  expect((await operations(page, "import_preview"))[1].params).toEqual({ paths: ["/synthetic/project/.env"], environment: "synthetic-environment", project: scope });
  expect(await operations(page, "import_cancel")).toHaveLength(1);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
  expect(await operations(page, "close_window")).toHaveLength(0);
});


test("a silent IPC transport times out and clears the entered master password", async ({ page }) => {
  await page.clock.install();
  await fixture(page, "unlock");
  await page.getByLabel("Master password", { exact: true }).fill("synthetic-master-password");
  await page.evaluate(() => { window.ipc = { postMessage() {} }; });
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await page.clock.runFor(30001);
  await expect(page.getByRole("alert")).toContainText("The operation timed out");
  await expect(page.getByLabel("Master password", { exact: true })).toHaveValue("");
});


for (const [outcome, reply, message] of [
  ["cancelled", { result: { cancelled: true } }, null],
  ["refused", { error: { code: "refused", message: "Change refused" } }, "Change refused"],
  ["stale", { error: { code: "stale_review", message: "Review again" } }, "Review again"],
  ["unconfirmed", { result: { access_ring: "critical" } }, "Could not confirm the access ring change"],
]) {
  test(`access ring change clears the previous success after blur (${outcome})`, async ({ page }) => {
    await fixture(page, "list", {
      credentials: [{ id: "synthetic-id", name: "synthetic-key", project: scope, project_id: "synthetic-project-id",
        type: "api_key", updated_at: "2026-01-01T00:00:00Z", access_ring: "restricted" }],
      ringReplies: [{ result: { access_ring: "critical" } }, reply],
      holdMethods: ["change_access_ring"],
    });
    const success = page.getByText("Access ring changed", { exact: true });
    const critical = page.getByRole("button", { name: /^Critical access ring/ });
    async function change(button, ring) {
      await button.click();
      await page.getByLabel("Access ring", { exact: true }).selectOption(ring);
      await page.getByRole("button", { name: "Continue" }).click();
      await expect(button).toBeDisabled();
    }
    await change(page.getByRole("button", { name: /^Restricted access ring/ }), "critical");
    await page.evaluate(() => window.releaseReply("change_access_ring"));
    await expect(success).toBeVisible();
    await change(critical, "restricted");
    await expect(success).toHaveCount(0);
    await page.evaluate(() => window.releaseReply("change_access_ring"));
    await expect(critical).toBeEnabled();
    if (message) await expect(page.getByRole("alert")).toContainText(message);
    else await expect(page.getByRole("alert")).toHaveCount(0);
    if (outcome === "stale") await expect.poll(async () => (await operations(page, "list_credentials")).length).toBe(3);
    await expect(success).toHaveCount(0);
    await page.evaluate(() => window.__wispkeyBlur());
    await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
    await expect(success).toHaveCount(0);
  });
}

for (const outcome of ["unchanged", "replaced", "missing", "different project", "saved"]) {
  test(`access ring success requires the saved credential (${outcome})`, async ({ page }) => {
    const key = { id: "synthetic-id", name: "synthetic-key", project: scope, project_id: "synthetic-project-id",
      type: "api_key", updated_at: "2026-01-01T00:00:00Z", access_ring: "critical" };
    const saved = { ...key, access_ring: "restricted", updated_at: "2026-01-01T00:01:00Z" };
    const inventory = {
      unchanged: [key], replaced: [{ ...saved, id: "replacement" }], missing: [],
      "different project": [{ ...saved, project_id: "other-id", project: "other" }], saved: [saved],
    }[outcome];
    await fixture(page, "list", { credentials: [key], ringReplies: [{ result: { access_ring: "restricted" }, inventory }] });
    await page.getByRole("button", { name: /^Critical access ring/ }).click();
    await page.getByLabel("Access ring", { exact: true }).selectOption("restricted");
    await page.getByRole("button", { name: "Continue" }).click();
    const success = page.getByText("Access ring changed", { exact: true });
    if (outcome === "saved") {
      await expect(success).toBeVisible();
      await expect(page.getByRole("button", { name: /^Restricted access ring/ })).toBeEnabled();
    } else {
      await expect(page.getByRole("alert")).toContainText("Could not confirm the access ring change");
      await expect(success).toHaveCount(0);
      await page.evaluate(() => window.__wispkeyBlur());
      await expect(success).toHaveCount(0);
    }
    expect(await operations(page, "change_access_ring")).toHaveLength(1);
  });
}

test("access ring waits for readback and ignores an older inventory reply", async ({ page }) => {
  const key = { id: "synthetic-id", name: "synthetic-key", project: scope, project_id: "synthetic-project-id",
    type: "api_key", updated_at: "2026-01-01T00:00:00Z", access_ring: "critical" };
  await fixture(page, "list", { credentials: [key], holdMethods: ["list_credentials"],
    ringReplies: [{ result: { access_ring: "restricted" }, inventory: [{ ...key, access_ring: "restricted" }] }] });
  const reads = async () => (await operations(page, "list_credentials")).length;
  await expect.poll(reads).toBe(1);
  await page.evaluate(() => window.releaseReply("list_credentials"));
  await page.getByRole("button", { name: "Recent", exact: true }).click();
  await expect.poll(reads).toBe(2);
  const critical = page.getByRole("button", { name: /^Critical access ring/ });
  await critical.click();
  await page.getByLabel("Access ring", { exact: true }).selectOption("restricted");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect.poll(reads).toBe(3);
  await expect(critical).toBeDisabled();
  const success = page.getByText("Access ring changed", { exact: true });
  await expect(success).toHaveCount(0);
  await page.evaluate(() => window.releaseReply("list_credentials", 1));
  await expect(success).toBeVisible();
  await page.evaluate(() => window.releaseReply("list_credentials"));
  await expect(page.getByRole("button", { name: /^Restricted access ring/ })).toBeEnabled();
  await expect(critical).toHaveCount(0);
});

for (const delivery of ["dropped", "oversized", "delayed approval", "dropped reply"]) {
  test(`access ring IPC recovers from ${delivery}`, async ({ page }) => {
    await page.clock.install();
    await fixture(page, "list", {
      holdMethods: ["change_access_ring"],
      ringReplies: [{ result: { access_ring: "critical" } }],
      credentials: [{
        id: "synthetic-id",
        name: "synthetic-key",
        project: scope,
        project_id: "synthetic-project-id",
        type: "api_key",
        partition: "default",
        updated_at: delivery === "oversized" ? "é".repeat(512 * 1024) : "2026-01-01T00:00:00Z",
        access_ring: "routine",
      }],
    });
    const ring = page.getByRole("button", { name: `Routine access ring for synthetic-key in ${scope}` });
    await ring.click();
    await page.getByLabel("Access ring", { exact: true }).selectOption("critical");
    await page.getByRole("button", { name: "Continue" }).click();

    if (delivery === "oversized") {
      await expect(page.getByRole("alert")).toContainText("Request exceeds the desktop size limit");
      expect(await operations(page, "change_access_ring")).toHaveLength(0);
    } else {
      const [posted] = await operations(page, "change_access_ring");
      const { id } = posted;
      if (delivery === "dropped") {
        await page.clock.runFor(30001);
        await expect(page.getByRole("alert")).toContainText("The operation timed out");
        await page.evaluate(id => {
          window.__wispkeyProgress(id, "prompt");
          window.__wispkeyResolve(id, { ok: true, result: { access_ring: "critical" } });
        }, id);
        await expect(page.getByRole("alert")).toContainText("The operation timed out");
      } else {
        await page.evaluate(id => window.__wispkeyProgress(id, "prompt"), id);
        await page.clock.runFor(40000);
        await expect(ring).toBeDisabled();
        await page.evaluate(id => window.__wispkeyProgress(id, "dispatch"), id);
        if (delivery === "delayed approval") {
          await page.evaluate(() => window.releaseReply("change_access_ring"));
          await expect(page.getByText("Access ring changed", { exact: true })).toBeVisible();
        } else {
          await page.clock.runFor(65001);
          await expect(page.getByRole("alert")).toContainText("Check its result before retrying.");
        }
      }
      expect(await operations(page, "change_access_ring")).toHaveLength(1);
    }
    if (delivery === "delayed approval") await expect(page.getByRole("button", { name: /^Critical access ring/ })).toBeEnabled();
    else await expect(ring).toBeEnabled();
  });
}

test("mixed HTTP and non-HTTP imports stay store-only until the non-HTTP row is excluded", async ({ page }) => {
  await page.setViewportSize({ width: 460, height: 360 });
  await fixture(page, "intake", { mixedImport: true, mixedEnvironments: true });
  await page.getByRole("button", { name: "Choose files to import" }).click();
  await expect(page.getByRole("heading", { name: "Review import" })).toBeVisible();
  expect((await page.locator("main").boundingBox()).height).toBeLessThanOrEqual(360);
  expect(await page.locator(".content").evaluate((content) => content.scrollHeight > content.clientHeight)).toBe(true);
  await expect.poll(async () => (await operations(page, "resize_window")).some((request) => request.params.height > 360)).toBe(true);
  await expect(page.getByLabel("Environment", { exact: true })).toHaveAttribute("placeholder", "From source files");
  await expect(page.getByRole("checkbox", { name: /^Save to/ })).toHaveAccessibleName(`Save to ${scope} / source environments`);
  const rewrite = page.getByRole("button", { name: "Replace HTTP values with tokens" });
  await expect(rewrite).toBeDisabled();
  await page.getByLabel("Import DATABASE_URL", { exact: true }).uncheck();
  await expect(rewrite).toBeEnabled();
  await rewrite.click();
  await page.getByLabel("Import DATABASE_URL", { exact: true }).check();
  await expect(rewrite).toBeDisabled();
  await expect(page.getByRole("button", { name: "Store only", exact: true })).toHaveAttribute("aria-pressed", "true");
  await page.getByLabel("Allowed hosts for API_KEY").fill("api.example.test");
  await page.getByRole("checkbox", { name: /^Save to/ }).check();
  await page.getByRole("button", { name: "Import 2", exact: true }).click();
  await expect.poll(async () => (await operations(page, "import_commit")).length).toBe(1);
  expect((await operations(page, "import_commit"))[0].params).toMatchObject({ rewrite_http: false, items: [{ id: "synthetic-item", selected: true, hosts: "api.example.test", action: "keep", environment: "default" }, { id: "synthetic-db-item", selected: true, hosts: "", action: "keep", environment: "synthetic-secondary" }] });
});

test("scope conflicts offer only skip or destination review", async ({ page }) => {
  await fixture(page, "intake", { scopeConflict: true, mixedImport: true });
  await page.getByRole("button", { name: "Choose files to import" }).click();
  await expect(page.getByRole("button", { name: "Keep stored", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Replace", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Import 2", exact: true })).toBeDisabled();
  await page.getByRole("button", { name: "Skip", exact: true }).click();
  await page.getByRole("checkbox", { name: /^Save to/ }).check();
  await page.getByRole("button", { name: "Import 1", exact: true }).click();
  await expect.poll(async () => (await operations(page, "import_commit")).length).toBe(1);
  expect((await operations(page, "import_commit"))[0].params.items).toEqual([{ id: "synthetic-item", selected: false, hosts: "", action: "skip", environment: "default" }, { id: "synthetic-db-item", selected: true, hosts: "", action: "keep", environment: "default" }]);
});

test("external unlock opens intake and loads the active scope", async ({ page }) => {
  await page.clock.install();
  await fixture(page, "unlock");
  await expect(page.getByLabel("Master password", { exact: true })).toBeVisible();
  await page.evaluate(() => { window.fixtureState.session_active = true; });
  await page.clock.runFor(2100);
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
  expect(await operations(page, "list_projects")).toHaveLength(1);
  expect((await operations(page, "list_partitions"))[0].params).toEqual({ project: scope });
});

test("late partition autofill requires destination confirmation again", async ({ page }) => {
  await fixture(page, "add", { holdMethods: ["list_partitions"] });
  await page.getByLabel("Name", { exact: true }).fill("synthetic-key");
  await page.getByLabel("Allowed hosts", { exact: true }).fill("api.example.test");
  await page.getByLabel("Secret", { exact: true }).fill("synthetic-secret");
  await page.getByRole("checkbox", { name: /^Save to/ }).check();
  await expect(page.getByLabel("Partition", { exact: true })).toHaveValue("");
  await expect.poll(async () => (await operations(page, "list_partitions")).length).toBeGreaterThan(0);
  await page.evaluate(() => window.releaseReply("list_partitions"));
  await expect(page.getByLabel("Partition", { exact: true })).toHaveValue("default");
  await expect(page.getByRole("checkbox", { name: /^Save to/ })).not.toBeChecked();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveText("Confirm the destination before saving");
  expect(await operations(page, "add_credential")).toHaveLength(0);
});

test("native picker survives a temporary hide but a blur discards its reply", async ({ page }) => {
  await fixture(page, "intake", { holdMethods: ["choose_import_files"] });
  const choose = page.getByRole("button", { name: "Choose files to import" });
  for (const blur of [true, false]) {
    await choose.click();
    await page.waitForFunction(() => window.heldReplies.some(reply => reply.method === "choose_import_files"));
    await page.evaluate(async (blur) => {
      Object.defineProperty(document, "hidden", { configurable: true, value: true });
      document.dispatchEvent(new Event("visibilitychange"));
      window.releaseReply("choose_import_files");
      await Promise.resolve();
      if (blur) window.__wispkeyBlur();
      delete document.hidden;
      document.dispatchEvent(new Event("visibilitychange"));
    }, blur);
    if (blur) expect(await operations(page, "import_preview")).toHaveLength(0);
  }
  await expect(page.getByRole("heading", { name: "Review import" })).toBeVisible();
  expect(await operations(page, "import_preview")).toHaveLength(1);
  expect(await operations(page, "import_commit")).toHaveLength(0);
});

test("a picker reply expires when the tray stays hidden", async ({ page }) => {
  await page.clock.install();
  await fixture(page, "intake", { holdMethods: ["choose_import_files"] });
  await page.getByRole("button", { name: "Choose files to import" }).click();
  await page.waitForFunction(() => window.heldReplies.some(reply => reply.method === "choose_import_files"));
  await page.evaluate(() => {
    Object.defineProperty(document, "hidden", { configurable: true, value: true });
    document.dispatchEvent(new Event("visibilitychange"));
    window.releaseReply("choose_import_files");
  });
  await page.clock.runFor(1100);
  await page.evaluate(() => {
    delete document.hidden;
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
  expect(await operations(page, "import_preview")).toHaveLength(0);
});

test("abandoned preview cancels its late plan without replacing navigation", async ({ page }) => {
  await fixture(page, "intake", { holdMethods: ["import_preview"] });
  await page.getByRole("button", { name: "Choose files to import" }).click();
  await expect(page.getByRole("heading", { name: "Scanning local sources" })).toBeVisible();
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Settings", exact: true })).toBeVisible();
  await page.evaluate(() => window.releaseReply("import_preview"));
  await expect.poll(async () => (await operations(page, "import_cancel")).length).toBe(1);
  await expect(page.getByRole("heading", { name: "Settings", exact: true })).toBeVisible();
  expect((await operations(page, "import_cancel"))[0].params).toEqual({ plan_id: "synthetic-plan" });
});

test("a save stays busy across blur and releases Intake when it settles", async ({ page }) => {
  await fixture(page, "add", { holdMethods: ["add_credential"] });
  await completeManual(page);
  await page.getByRole("checkbox", { name: /^Save to/ }).check();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect.poll(async () => (await operations(page, "add_credential")).length).toBe(1);
  await page.evaluate(() => window.__wispkeyBlur());
  const dropTarget = page.getByRole("button", { name: "Choose files to import" });
  await expect(dropTarget).toBeDisabled();
  await expect(page.getByLabel("Secret", { exact: true })).toHaveCount(0);
  await page.locator(".dropzone").hover();
  await expect(page.getByRole("button", { name: "Add credential", exact: true })).toBeDisabled();
  await page.evaluate(() => window.releaseReply("add_credential"));
  await expect(page.getByRole("status")).toHaveText("Saved");
  await expect(dropTarget).toBeEnabled();
  await page.evaluate(() => window.__wispkeyBlur());
  await expect(page.getByRole("status")).toHaveText("Saved");
  await dropTarget.focus();
  await page.getByRole("button", { name: "Add credential", exact: true }).click();
  await expect(page.getByLabel("Secret", { exact: true })).toHaveValue("");
  expect(await operations(page, "add_credential")).toHaveLength(1);
});

test("an import reply after blur retains counts and source warning without private metadata", async ({ page }) => {
  await fixture(page, "intake", { holdMethods: ["import_commit"], sourceFailure: true });
  await page.getByRole("button", { name: "Choose files to import" }).click();
  await page.getByLabel("Allowed hosts for API_KEY").fill("api.example.test");
  await page.getByRole("checkbox", { name: /^Save to/ }).check();
  await page.getByRole("button", { name: "Import 1", exact: true }).click();
  await expect.poll(async () => (await operations(page, "import_commit")).length).toBe(1);
  await page.evaluate(() => window.__wispkeyBlur());
  await expect(page.locator(".content")).toHaveAttribute("aria-busy", "true");
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeDisabled();
  await page.evaluate(() => window.releaseReply("import_commit"));
  await expect(page.locator(".content")).toHaveAttribute("aria-busy", "false");
  await expect(page.getByRole("heading", { name: "1 credential stored" })).toBeVisible();
  await expect(page.getByText("Credentials were saved. Review the source files before retrying.", { exact: true })).toBeVisible();
  await expect(page.getByText(".env", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Synthetic source is read-only", { exact: true })).toHaveCount(0);
  await page.evaluate(() => window.__wispkeyBlur());
  await expect(page.getByRole("heading", { name: "1 credential stored" })).toBeVisible();
  await expect(page.getByText("Credentials were saved. Review the source files before retrying.", { exact: true })).toBeVisible();
});

async function submitPasswordChange(page, { current = "", next = "synthetic-new-password", confirmation = next } = {}) {
  await page.getByRole("button", { name: "Change vault password", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Change vault password" })).toBeVisible();
  for (const label of ["Current password", "New password", "Confirm new password"]) await expect(page.getByLabel(label, { exact: true })).toHaveAttribute("type", "password");
  await page.getByLabel("Current password", { exact: true }).fill(current);
  await page.getByLabel("New password", { exact: true }).fill(next);
  await page.getByLabel("Confirm new password", { exact: true }).fill(confirmation);
  await page.getByRole("button", { name: "Save", exact: true }).click();
}

test("short tray screens keep password actions reachable and Cancel clears all fields", async ({ page }) => {
  await page.setViewportSize({ width: 460, height: 320 });
  await fixture(page, "settings", { status: { ...relayCapable, touch_id_supported: true } });
  const change = page.getByRole("button", { name: "Change vault password" });
  await change.click();
  const current = page.getByLabel("Current password", { exact: true });
  await current.fill("synthetic-only");
  const save = page.getByRole("button", { name: "Save", exact: true });
  await save.scrollIntoViewIfNeeded();
  await expect(save).toBeInViewport({ ratio: 1 });
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Cloud Sync" })).toBeVisible();
  await change.click();
  await expect(current).toHaveValue("");
  expect(await operations(page, "change_master_password")).toHaveLength(0);
});

test("vault password change sends a blank legacy current password and refreshes the session", async ({ page }) => {
  await fixture(page, "settings");
  await submitPasswordChange(page);
  await expect(page.getByRole("status")).toHaveText("Vault password changed");
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  expect((await operations(page, "change_master_password")).map((call) => call.params)).toEqual([{ current_password: "", new_password: "synthetic-new-password", confirm_password: "synthetic-new-password" }]);
  await expect.poll(async () => (await operations(page, "status")).length).toBeGreaterThan(1);
  await page.getByRole("button", { name: "Change vault password", exact: true }).click();
  for (const label of ["Current password", "New password", "Confirm new password"]) await expect(page.getByLabel(label, { exact: true })).toHaveValue("");
});

test("committed vault password change without a session opens Unlock", async ({ page }) => {
  await fixture(page, "settings", { passwordChangeSession: false });
  await submitPasswordChange(page, { current: "synthetic-old-password" });
  await expect(page.getByLabel("Master password", { exact: true })).toBeVisible();
  await expect(page.getByRole("status")).toHaveText("Password changed. Unlock with the new password.");
});

test("incomplete vault password change reply does not report success", async ({ page }) => {
  await fixture(page, "settings", { passwordChangeResult: { session_active: false } });
  await submitPasswordChange(page, { current: "synthetic-old-password" });
  await expect(page.getByRole("alert")).toHaveText("Check whether the password changed before you retry.");
  await expect(page.getByRole("status")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Change vault password" })).toBeVisible();
  expect(await operations(page, "change_master_password")).toHaveLength(1);
});

test("busy vault password change explains the open processes and clears every field", async ({ page }) => {
  await fixture(page, "settings", { passwordChangeError: { code: "busy", message: "vault is busy" } });
  await submitPasswordChange(page, { current: "synthetic-old-password" });
  await expect(page.getByRole("alert")).toHaveText("Stop the WispKey proxy and MCP server, then try again.");
  for (const label of ["Current password", "New password", "Confirm new password"]) await expect(page.getByLabel(label, { exact: true })).toHaveValue("");
});

test("vault password change rejects a mismatch locally and blocks duplicate submission", async ({ page }) => {
  await fixture(page, "settings", { holdMethods: ["change_master_password"] });
  await submitPasswordChange(page, { confirmation: "synthetic-other-password" });
  await expect(page.getByRole("alert")).toHaveText("Passwords must match");
  expect(await operations(page, "change_master_password")).toHaveLength(0);
  await page.getByLabel("New password", { exact: true }).fill("synthetic-new-password");
  await page.getByLabel("Confirm new password", { exact: true }).fill("synthetic-new-password");
  await page.getByLabel("Confirm new password", { exact: true }).press("Enter");
  await expect(page.getByRole("button", { name: "Save", exact: true })).toBeDisabled();
  await page.evaluate(() => document.querySelector("form").requestSubmit());
  expect(await operations(page, "change_master_password")).toHaveLength(1);
  await page.evaluate(() => window.releaseReply("change_master_password"));
  await expect(page.getByRole("status")).toHaveText("Vault password changed");
});

test("locked settings hide the vault password change", async ({ page }) => {
  await fixture(page, "settings", { status: { session_active: false } });
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Change vault password", exact: true })).toHaveCount(0);
});

test("the header only shows an update for a newer desktop release", async ({ page }) => {
  await fixture(page, "settings", { status: { session_active: false } });
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  await expect(page.getByRole("button", { name: /WispKey update/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Download main builds" })).toHaveCount(0);
});

test("a locked tray downloads, verifies and installs a desktop release", async ({ page }) => {
  await page.clock.install();
  await fixture(page, "unlock", { update: { phase: "available", version: "0.8.3" } });
  await page.getByRole("button", { name: "WispKey update 0.8.3" }).click();
  await expect(page.getByRole("progressbar", { name: "Downloading the desktop bundle" })).toBeVisible();
  expect((await operations(page, "update_download")).map((call) => call.params)).toEqual([{}]);
  await page.evaluate(() => { window.fixtureUpdate.phase = "verifying"; });
  await page.clock.runFor(2100);
  await expect(page.getByRole("progressbar", { name: "Verifying the published bundle" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Install and restart" })).toHaveCount(0);
  await page.evaluate(() => { window.fixtureUpdate.phase = "ready"; });
  await page.clock.runFor(2100);
  await page.getByRole("button", { name: "Install and restart" }).click();
  await expect(page.getByRole("progressbar", { name: "Installing and restarting WispKey" })).toBeVisible();
  expect((await operations(page, "update_install")).map((call) => call.params)).toEqual([{}]);
  expect(await operations(page, "unlock")).toHaveLength(0);
});

test("a failed release verification offers a retry without accepting installation", async ({ page }) => {
  await fixture(page, "unlock", { update: {
    phase: "failed", version: "0.8.3", error: "Update checksum verification failed",
  } });
  await page.getByRole("button", { name: "WispKey update 0.8.3" }).click();
  await expect(page.getByRole("alert")).toHaveText("Update checksum verification failed");
  await expect(page.getByRole("button", { name: "Install and restart" })).toHaveCount(0);
  await page.getByRole("button", { name: "Retry download" }).click();
  await expect(page.getByRole("progressbar", { name: "Downloading the desktop bundle" })).toBeVisible();
  expect(await operations(page, "update_install")).toHaveLength(0);
});

const relayCapable = { capabilities: ["relay"] };
const relayReady = { approval_passphrase_set: true, owner_signed_in: true, transfer: null };
const relayRequests = {
  approvals: [
    { id: "synthetic-device-request", tier: "device", device: "synthetic-laptop", code: "SYN-0001" },
    { id: "synthetic-critical-request", tier: "critical", credential: "synthetic-root-key", agent: "synthetic-agent", device: "synthetic-laptop", action: "Use in request", destination: "admin.example.test" },
  ],
  unavailable: [{ id: "synthetic-expired-request", credential: "synthetic-old-key", reason: "expired" }],
};

async function openApprovals(page) {
  await page.getByRole("button", { name: "Open owner approvals", exact: true }).click();
}

test("a pending device opens approvals with only the decision buttons", async ({ page }) => {
  await fixture(page, "intake", {
    status: { ...relayCapable, relay_pending: true },
    relay: { status: relayReady, approvals: [relayRequests.approvals[0]] },
  });
  const device = page.getByRole("region", { name: "Approve device" });
  await expect(device.getByRole("button")).toHaveText(["Deny", "Approve"]);
  await expect(page.getByRole("button", { name: "Back", exact: true })).toHaveCount(0);
});

test("the last decision returns home and closes while earlier decisions stay open", async ({ page }) => {
  await fixture(page, "settings", { status: relayCapable, holdMethods: ["relay_decide_approval"], relay: { status: relayReady, approvals: relayRequests.approvals } });
  await openApprovals(page);
  const settle = () => page.evaluate(() => {
    window.fixtureRelay.approvals = window.fixtureRelay.approvals.slice(1);
    window.releaseReply("relay_decide_approval");
  });
  const device = page.getByRole("region", { name: "Approve device" });
  const critical = page.getByRole("region", { name: "Critical request" });
  await device.getByRole("button", { name: "Approve", exact: true }).click();
  await expect.poll(async () => (await operations(page, "relay_decide_approval")).length).toBe(1);
  await settle();
  await expect(device).toHaveCount(0);
  await expect(critical).toBeVisible();
  expect(await operations(page, "close_window")).toHaveLength(0);
  await critical.getByRole("button", { name: "Deny", exact: true }).click();
  await expect.poll(async () => (await operations(page, "relay_decide_approval")).length).toBe(2);
  await settle();
  await expect.poll(async () => (await operations(page, "close_window")).length).toBe(1);
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
});

test("the owner can approve a headless device for the displayed project", async ({ page }) => {
  const enrollment = { ...relayRequests.approvals[0], headless: true, project: "synthetic-project" };
  await fixture(page, "intake", {
    status: { ...relayCapable, relay_pending: true },
    relay: { status: relayReady, approvals: [enrollment] },
  });
  const device = page.getByRole("region", { name: "Approve headless device" });
  await expect(device.getByText("synthetic-project", { exact: true })).toBeVisible();
  await expect(device.getByText("SYN-0001", { exact: true })).toBeVisible();
  await device.getByRole("button", { name: "Approve", exact: true }).click();
  await expect.poll(async () => (await operations(page, "relay_decide_approval")).map(call => call.params))
    .toEqual([{ id: enrollment.id, decision: "allow" }]);
  await expect(page.getByRole("status")).toHaveText("Pairing approval submitted");
});

test("an offline owner can open Cloud Relay and unlock before accessing approvals", async ({ page }) => {
  await page.clock.install();
  await fixture(page, "settings");
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Open owner approvals", exact: true })).toHaveCount(0);
  await page.evaluate(() => { window.fixtureState.capabilities = ["relay"]; window.fixtureState.session_active = false; });
  await page.clock.runFor(2100);
  await expect(page.getByRole("button", { name: "Vault locked", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Unlock", exact:true }).click();
  await expect(page.getByLabel("Master password", {exact:true})).toBeVisible();
  expect(await operations(page, "relay_status")).toHaveLength(0);
  await page.evaluate((ready) => {
    window.fixtureRelay = { status: { ...ready, owner_signed_in: false } };
  }, relayReady);
  await page.getByLabel("Master password", { exact: true }).fill("synthetic-master-password");
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await page.getByRole("button", {name:"Settings",exact:true}).click();
  await openApprovals(page);
  await expect(page.getByRole("button", { name: "Sign in to Cloud" })).toBeVisible();
});

test("a queued pairing prompts for unlock and waits for explicit approval", async ({ page }) => {
  await page.clock.install();
  const pairing = relayRequests.approvals[0];
  await fixture(page, "unlock", {
    status: { ...relayCapable, session_active: false },
    relay: { status: relayReady, approvals: [pairing] },
  });
  await expect(page.getByLabel("Master password", { exact: true })).toBeVisible();
  await page.evaluate(() => { window.fixtureState.relay_pairing_waiting = true; });
  await page.clock.runFor(2100);
  await expect(page.getByRole("heading", { name: "Unlock for Cloud Relay" })).toBeVisible();
  await expect(page.getByText(pairing.code, { exact: true })).toHaveCount(0);
  expect(await operations(page, "relay_list_approvals")).toHaveLength(0);

  await page.getByLabel("Master password", { exact: true }).fill("synthetic-master-password");
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  const approval = page.getByRole("region", { name: "Approve device" });
  await expect(approval.getByText(pairing.code, { exact: true })).toBeVisible();
  expect(await operations(page, "relay_decide_approval")).toHaveLength(0);
  await approval.getByRole("button", { name: "Approve", exact: true }).click();
  await expect.poll(async () => (await operations(page, "relay_decide_approval")).map(call => call.params))
    .toEqual([{ id: pairing.id, decision: "allow" }]);

  await page.getByRole("button", { name: "Credentials", exact: true }).click();
  await page.getByRole("button", { name: "By project", exact: true }).click();
  await expect(page.getByLabel("Project", { exact: true }).locator("option")).toHaveText([scope]);
});

test("an expired owner session prompts for unlock and Cloud sign-in", async ({ page }) => {
  await fixture(page, "unlock", {
    status: { ...relayCapable, session_active: false, relay_session_expired: true },
    relay: { status: { ...relayReady, owner_signed_in: false, relay_session_expired: true } },
  });
  await expect(page.getByRole("heading", { name: "Unlock for Cloud Relay" })).toBeVisible();
  expect(await operations(page, "relay_status")).toHaveLength(0);
  await page.getByLabel("Master password", { exact: true }).fill("synthetic-master-password");
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Cloud Relay sign-in expired" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign in to Cloud" })).toBeVisible();
});

test("a second pairing reopens the approval view while the first pairing still waits", async ({ page }) => {
  await page.clock.install();
  const first = relayRequests.approvals[0];
  const second = { ...first, id: "second-pairing", code: "SYN-0002" };
  await fixture(page, "intake", {
    status: { ...relayCapable, relay_pending: true, relay_attention_id: first.id },
    relay: { status: relayReady, approvals: [first] },
  });
  await expect(page.getByText(first.code, { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Intake", exact: true }).click();
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
  await page.evaluate((request) => {
    window.fixtureState.relay_attention_id = request.id;
    window.fixtureRelay.approvals.push(request);
  }, second);
  await page.clock.runFor(2100);
  await expect(page.getByText(first.code, { exact: true })).toBeVisible();
  await expect(page.getByText(second.code, { exact: true })).toBeVisible();
  expect(await operations(page, "relay_decide_approval")).toHaveLength(0);
});

test("approval passphrase setup rejects a mismatch locally and clears every field", async ({ page }) => {
  await fixture(page, "settings", { status: relayCapable, relay: { status: { ...relayReady, approval_passphrase_set: false } } });
  await openApprovals(page);
  await expect(page.getByRole("heading", { name: "Set approval passphrase" })).toBeVisible();
  for (const label of ["Approval passphrase", "Confirm approval passphrase"]) await expect(page.getByLabel(label, { exact: true })).toHaveAttribute("type", "password");
  await page.getByLabel("Approval passphrase", { exact: true }).fill("synthetic-passphrase");
  await page.getByLabel("Confirm approval passphrase", { exact: true }).fill("synthetic-other");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveText("Passphrases must match");
  expect(await operations(page, "relay_set_approval_passphrase")).toHaveLength(0);
  await expect(page.getByLabel("Approval passphrase", { exact: true })).toHaveValue("");
  await page.getByLabel("Approval passphrase", { exact: true }).fill("synthetic-passphrase");
  await page.getByLabel("Confirm approval passphrase", { exact: true }).fill("synthetic-passphrase");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("Approval passphrase set");
  expect((await operations(page, "relay_set_approval_passphrase")).map((call) => call.params)).toEqual([{ approval_passphrase: "synthetic-passphrase", confirm_approval_passphrase: "synthetic-passphrase" }]);
  for (const label of ["Approval passphrase", "Confirm approval passphrase"]) await expect(page.getByLabel(label, { exact: true })).toHaveValue("");
});

test("the tray shows owner sign-out and starts native sign-in", async ({ page }) => {
  await fixture(page, "settings", { status: relayCapable, relay: { status: relayReady } });
  await openApprovals(page);
  await expect(page.getByText("No pending requests", { exact: true })).toBeVisible();
  await page.evaluate(() => { window.fixtureRelay.status.owner_signed_in = false; });
  await expect(page.getByRole("heading", { name: "Cloud Relay signed out", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Sign in to Cloud", exact: true }).click();
  await expect.poll(async () => (await operations(page, "relay_owner_sign_in")).length).toBe(1);
  expect((await operations(page, "relay_owner_sign_in"))[0].params).toEqual({});
});

test("owner sign-in shows a background failure and permits retry", async ({ page }) => {
  const message = "Cloud does not support relay sign-in at this address.";
  await fixture(page, "settings", { status: relayCapable, relay: {
    status: { ...relayReady, owner_signed_in: false },
    signInError: { code: "relay_sign_in_failed", message },
  } });
  await openApprovals(page);
  const signIn = page.getByRole("button", { name: "Sign in to Cloud", exact: true });
  await signIn.click();
  await expect(page.getByRole("alert")).toHaveText(message);
  await expect(signIn).toBeEnabled();
  await page.evaluate(() => {
    window.fixtureRelay.statusError = null;
    window.fixtureRelay.signInError = null;
  });
  await signIn.click();
  await expect(page.getByRole("status")).toHaveText("Waiting for Cloud sign-in.");
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("approval decisions send exact request IDs and clear the critical passphrase", async ({ page }) => {
  await fixture(page, "settings", { status: relayCapable, relay: { status: relayReady, ...relayRequests } });
  await openApprovals(page);
  const device = page.getByRole("region", { name: "Approve device" });
  const critical = page.getByRole("region", { name: "Critical request" });
  await expect(device.getByText("Match this code on the device before approving.", { exact: true })).toBeVisible();
  await expect(critical.getByText("admin.example.test", { exact: true })).toBeVisible();
  await device.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("Request allowed");
  await critical.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(phraseInput(page)).toBeFocused();
  await approvalButton(page).click();
  expect(await operations(page, "relay_decide_approval")).toHaveLength(1);
  await phraseInput(page).fill("synthetic-passphrase");
  await approvalButton(page).click();
  await expect.poll(async () => (await operations(page, "relay_decide_approval")).length).toBe(2);
  await expect(phraseInput(page)).toHaveCount(0);
  await critical.getByRole("button", { name: "Deny", exact: true }).click();
  await expect.poll(async () => (await operations(page, "relay_decide_approval")).length).toBe(3);
  expect((await operations(page, "relay_decide_approval")).map((call) => call.params)).toEqual([
    { id: "synthetic-device-request", decision: "allow" },
    { id: "synthetic-critical-request", decision: "allow", approval_passphrase: "synthetic-passphrase" },
    { id: "synthetic-critical-request", decision: "deny" },
  ]);
});

test("approval buttons stay inside their row at fractional label widths", async ({ page }) => {
  await fixture(page, "settings", { status: relayCapable, relay: { status: relayReady, approvals: [relayRequests.approvals[1]] } });
  await openApprovals(page);
  const row = page.getByRole("region", { name: "Critical request" }).locator(".actions");
  await expect(row.getByRole("button")).toHaveText(["Deny", "Approve"]);
  // System fonts give each label a different size and fractional width.
  const failures = await row.evaluate((node) => {
    const bounds = node.getBoundingClientRect();
    const buttons = [...node.children];
    const spacings = Array.from({ length: 240 }, (_, step) => step / 200);
    return [13, 15, 17].flatMap((size) => spacings.filter((spacing) => {
      for (const button of buttons) Object.assign(button.style, { fontSize: `${size}px`, letterSpacing: `${spacing}px` });
      return buttons.some((button) => {
        const { left, right } = button.getBoundingClientRect();
        return left < bounds.left || right > bounds.right || button.scrollWidth > button.clientWidth;
      });
    }).map((spacing) => ({ size, spacing })));
  });
  expect(failures).toEqual([]);
});

test("an automatic unlock never decides a waiting approval", async ({ page }) => {
  const critical = relayRequests.approvals[1];
  await fixture(page, "intake", {
    status: { ...relayCapable, ...touchLocked, relay_pending: true, relay_attention_id: critical.id },
    relay: { status: relayReady, approvals: [critical] },
  });
  await requestUnlock(page, 1);
  const approve = page.getByRole("region", { name: "Critical request" }).getByRole("button", { name: "Approve", exact: true });
  await expect(approve).toBeEnabled();
  await requestUnlock(page, 2);
  await expect(approve).toBeEnabled();
  expect(await operations(page, "unlock_touch_id")).toHaveLength(1);
  expect(await operations(page, "relay_decide_approval")).toHaveLength(0);
  expect(await operations(page, "close_window")).toHaveLength(0);
  await approve.click();
  await expect.poll(async () => (await operations(page, "relay_decide_approval")).map((call) => call.params))
    .toEqual([{ id: critical.id, decision: "allow" }]);
  expect(await operations(page, "unlock_touch_id")).toHaveLength(1);
});

test("a critical operation shows its destination and offers one confirmed request only", async ({ page }) => {
  const operation = {
    id: "synthetic-operation-request", tier: "critical_operation", credential: "synthetic-deploy-key",
    agent: "synthetic-agent", device: "synthetic-laptop", action: "operation.ssh-helper",
    destination: `check-host on build-host (runner@192.0.2.10:22 (SHA256:${"A".repeat(43)}), command: /usr/bin/uname -s)`,
  };
  await fixture(page, "settings", { status: relayCapable, relay: { status: relayReady, approvals: [operation] } });
  await openApprovals(page);
  const card = page.getByRole("region", { name: "Critical operation" });
  await expect(card.getByText("SSH operation", { exact: true })).toBeVisible();
  const destination = card.getByText(operation.destination, { exact: true });
  await expect(destination).toBeVisible();
  expect(await destination.evaluate((row) => row.scrollWidth <= row.clientWidth && row.scrollHeight <= row.clientHeight)).toBe(true);
  await expect(card.getByRole("button")).toHaveText(["Deny", "Approve"]);
  await card.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(confirmation(page)).toContainText(operation.destination);
  await expect(phraseInput(page)).toBeFocused();
  expect(await operations(page, "relay_decide_approval")).toHaveLength(0);
  await phraseInput(page).fill("synthetic-passphrase");
  await approvalButton(page).click();
  await expect.poll(async () => (await operations(page, "relay_decide_approval")).map((call) => call.params)).toEqual([
    { id: operation.id, decision: "allow", approval_passphrase: "synthetic-passphrase" },
  ]);
});

test("each critical review starts a new scan and a decline offers the enrolled phrase", async ({ page }) => {
  const touch = { ...relayCapable, touch_id_supported: true, touch_id_enabled: true };
  const critical = relayRequests.approvals[1];
  const decisions = async () => (await operations(page, "relay_decide_approval")).map((call) => call.params);
  await fixture(page, "settings", { status: touch, declineScan: "relay_decide_approval",
    relay: { status: relayReady, approvals: [critical] } });
  await openApprovals(page);
  const card = page.getByRole("region", { name: "Critical request" });
  const passphrase = phraseInput(page);
  await expect(passphrase).toHaveCount(0);
  const fits = await card.locator(".actions").evaluate((row) => {
    const buttons = [...row.children];
    const bounds = row.getBoundingClientRect();
    return { count: buttons.length, rows: new Set(buttons.map((node) => node.getBoundingClientRect().y)).size,
      outside: buttons.some((node) => node.getBoundingClientRect().left < bounds.left || node.getBoundingClientRect().right > bounds.right), clipped: buttons.some((node) => node.scrollWidth > node.clientWidth) };
  });
  expect(fits).toEqual({ count: 2, rows: 1, outside: false, clipped: false });
  await card.getByRole("button", { name: "Approve", exact: true }).click();
  await expect.poll(decisions).toEqual([{ id: critical.id, decision: "allow" }]);
  await passphrase.fill("synthetic-discard");
  await confirmation(page).getByRole("button", { name: "Cancel" }).click();
  await card.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(passphrase).toHaveValue("");
  await passphrase.fill("synthetic-passphrase");
  await approvalButton(page).click();
  await expect.poll(decisions).toEqual([
    { id: critical.id, decision: "allow" },
    { id: critical.id, decision: "allow" },
    { id: critical.id, decision: "allow", approval_passphrase: "synthetic-passphrase" },
  ]);
});

test("without Touch ID the owner can switch from approval passphrase to master password", async ({ page }) => {
  const critical = relayRequests.approvals[1];
  await fixture(page, "settings", { status: { ...relayCapable, touch_id_supported: false, touch_id_enabled: true },
    relay: { status: relayReady, approvals: [critical] } });
  await openApprovals(page);
  await page.getByRole("region", { name: "Critical request" }).getByRole("button", { name: "Approve" }).click();
  await expect(phraseInput(page)).toBeFocused();
  await phraseInput(page).fill("synthetic-unsent");
  await confirmation(page).getByRole("button", { name: "Use master password" }).click();
  const master = confirmation(page).getByLabel("Master password");
  await expect(master).toHaveValue("");
  expect(await operations(page, "relay_decide_approval")).toHaveLength(0);
  await master.fill("synthetic-master");
  await approvalButton(page).click();
  await expect.poll(async () => (await operations(page, "relay_decide_approval")).map((call) => call.params))
    .toEqual([{ id: critical.id, decision: "allow", master_password: "synthetic-master" }]);
});

test("Cloud pairing refusals explain the device limit and closed requests", async ({ page }) => {
  const unavailable = [
    { id: "limit", credential: "Device pairing", reason: "machine_limit_reached" },
    { id: "closed", credential: "Device pairing", reason: "request_not_completable" },
  ];
  await fixture(page, "settings", { status: relayCapable, relay: { status: relayReady, unavailable } });
  await openApprovals(page);
  const list = page.getByRole("region", { name: "Unavailable requests" });
  await expect(list.getByText(/device limit/)).toBeVisible();
  await expect(list.getByText("This pairing request is closed.")).toBeVisible();
});

test("removing unavailable request metadata never removes a credential", async ({ page }) => {
  await fixture(page, "settings", { status: relayCapable, relay: { status: relayReady, ...relayRequests } });
  await openApprovals(page);
  const unavailable = page.getByRole("region", { name: "Unavailable requests" });
  await expect(unavailable.getByText("Expired", { exact: true })).toBeVisible();
  await unavailable.getByRole("button", { name: "Remove metadata for synthetic-old-key", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("Request metadata removed");
  expect((await operations(page, "relay_remove_unavailable")).map((call) => call.params)).toEqual([{ id: "synthetic-expired-request" }]);
  expect(await operations(page, "remove_credential")).toHaveLength(0);
});

test("ownership transfer prepares with a passphrase and confirms by exact ID", async ({ page }) => {
  await fixture(page, "settings", { status: relayCapable, settings: { relay: { role: "owner", state: "replacement" } }, relay: { status: { ...relayReady, transfer: { id: "synthetic-transfer", stage: "prepare", device: "synthetic-desktop", code: "SYN-0002" } } } });
  await expect(page.getByText("Ownership transfer is pending.")).toBeVisible();
  await openApprovals(page);
  await expect(page.getByRole("heading", { name: "Prepare this device to become owner" })).toBeVisible();
  await page.getByLabel("Approval passphrase", { exact: true }).fill("synthetic-passphrase");
  await page.evaluate(() => { window.fixtureRelay.status = { ...window.fixtureRelay.status, transfer: { id: "synthetic-transfer", stage: "confirm", from: "synthetic-laptop", to: "synthetic-desktop", code: "SYN-0002" } }; });
  await page.getByRole("button", { name: "Verify", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("Device verified");
  expect((await operations(page, "relay_prepare_transfer")).map((call) => call.params)).toEqual([{ id: "synthetic-transfer", approval_passphrase: "synthetic-passphrase" }]);
  await expect(page.getByRole("heading", { name: "Transfer ownership" })).toBeVisible();
  await expect(page.getByText("Match this code on the new owner device. Keep both devices online.", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Transfer", exact: true }).click();
  await expect(page.getByRole("status")).toHaveText("Transfer approved");
  expect((await operations(page, "relay_confirm_transfer")).map((call) => call.params)).toEqual([{ id: "synthetic-transfer" }]);
});

test("a relay reply after blur is ignored and an invalid projection fails closed", async ({ page }) => {
  await fixture(page, "settings", { status: relayCapable, holdMethods: ["relay_list_approvals"], relay: { status: relayReady, ...relayRequests } });
  await openApprovals(page);
  await expect.poll(async () => (await operations(page, "relay_list_approvals")).length).toBe(1);
  await page.evaluate(() => window.__wispkeyBlur());
  await page.evaluate(() => window.releaseReply("relay_list_approvals"));
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
  await expect(page.getByText("synthetic-api-key", { exact: true })).toHaveCount(0);
  await page.evaluate(() => { window.fixtureRelay.approvals = [{ id: "synthetic-bad-request", tier: "constructor", credential: "synthetic-key", agent: "synthetic-agent", device: "synthetic-laptop", action: "Read", destination: "api.example.test" }]; });
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await openApprovals(page);
  await expect.poll(async () => (await operations(page, "relay_list_approvals")).length).toBe(2);
  await page.evaluate(() => window.releaseReply("relay_list_approvals"));
  await expect(page.getByRole("alert")).toHaveText("Invalid approval list");
  await expect(page.getByRole("region", { name: "Approve device" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Deny", exact: true })).toHaveCount(0);
});

test("an approval reply after blur cannot show a notice in Intake", async ({ page }) => {
  await fixture(page, "settings", { status: relayCapable, holdMethods: ["relay_decide_approval"], relay: { status: relayReady, ...relayRequests } });
  await openApprovals(page);
  await page.getByRole("region", { name: "Approve device" }).getByRole("button", { name: "Approve", exact: true }).click();
  await expect.poll(async () => (await operations(page, "relay_decide_approval")).length).toBe(1);
  await page.evaluate(() => window.__wispkeyBlur());
  await page.evaluate(() => window.releaseReply("relay_decide_approval"));
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeEnabled();
  await expect(page.getByText("Request allowed", { exact: true })).toHaveCount(0);
});

test("duplicate request IDs cannot be rendered as an approval and an unavailable row", async ({ page }) => {
  const unavailable = [{ id: relayRequests.approvals[0].id, credential: "synthetic-key", reason: "expired" }];
  await fixture(page, "settings", { status: relayCapable, relay: { status: relayReady, approvals: relayRequests.approvals, unavailable } });
  await openApprovals(page);
  await expect(page.getByRole("alert")).toHaveText("Invalid approval list");
  await expect(page.getByRole("button", { name: "Approve", exact: true })).toHaveCount(0);
});

test("a withdrawn relay capability closes the approvals view", async ({ page }) => {
  await page.clock.install();
  await fixture(page, "settings", { status: relayCapable, relay: { status: relayReady, ...relayRequests } });
  await openApprovals(page);
  await expect(page.getByRole("region", { name: "Critical request" })).toBeVisible();
  await page.evaluate(() => { window.fixtureState.capabilities = []; });
  await page.clock.runFor(2100);
  await expect(page.getByRole("heading", { name: "Settings" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Critical request" })).toHaveCount(0);
});

test("the expired owner session opens sign-in and the relay view refreshes after renewal", async ({ page }) => {
  await page.clock.install();
  await fixture(page, "intake", {
    status: { ...relayCapable, relay_pending: false },
    relay: { status: relayReady },
  });
  await expect(page.getByRole("button", { name: "Choose files to import" })).toBeVisible();
  await page.evaluate(() => {
    window.fixtureState.relay_session_expired = true;
    window.fixtureRelay.status.owner_signed_in = false;
    window.fixtureRelay.status.relay_session_expired = true;
  });
  await page.clock.runFor(2100);
  await expect(page.getByRole("heading", { name: "Cloud Relay sign-in expired" })).toBeVisible();
  expect(await operations(page, "relay_list_approvals")).toHaveLength(0);
  await page.getByRole("button", { name: "Sign in to Cloud" }).click();
  await expect.poll(async () => (await operations(page, "relay_owner_sign_in")).length).toBe(1);
  await page.evaluate(({ ready, requests }) => {
    window.fixtureState.relay_session_expired = false;
    window.fixtureRelay = { status: ready, ...requests };
  }, { ready: relayReady, requests: relayRequests });
  await page.clock.runFor(2100);
  const critical = page.getByRole("region", { name: "Critical request" });
  const review = critical.getByRole("button", { name: "Approve", exact: true });
  await review.click();
  const passphrase = phraseInput(page);
  await passphrase.fill("synthetic-passphrase");
  await page.clock.runFor(2100);
  await expect(passphrase).toHaveValue("synthetic-passphrase");
  await page.evaluate(() => { window.fixtureRelay.approvals = []; });
  await page.clock.runFor(2100);
  await expect(confirmation(page)).toHaveCount(0);
  await expect(critical).toHaveCount(0);
  await page.evaluate((requests) => { window.fixtureRelay.approvals = requests.approvals; }, relayRequests);
  await page.clock.runFor(2100);
  await review.click();
  await expect(passphrase).toHaveValue("");
  expect(await operations(page, "relay_decide_approval")).toHaveLength(0);
});

test("Sync sign-in, cancellation and sign-out never change owner approval routing", async ({ page }) => {
  await page.clock.install();
  await page.setViewportSize({width:460,height:370});
  await page.addInitScript(() => { window.__WISPKEY_DESKTOP_VERSION = "0.0.1"; });
  await fixture(page,"settings",{status:{...relayCapable,touch_id_supported:true}});
  await expect(page.getByText("Version 0.0.1")).toBeVisible();
  await expect(page.locator("header button")).toHaveCount(4);
  expect(await page.locator("header button").evaluateAll(nodes => nodes.map(node => node.ariaLabel))).toEqual(["Intake","Credentials","Lock vault","Settings"]);
  await expect(page.getByRole("switch",{name:"Send requests to main device"})).toBeDisabled();
  await expect(page.getByText("Signed in to Cloud Relay.")).toBeVisible();
  expect(await operations(page,"cloud_sync_sign_in")).toHaveLength(0);
  await page.getByRole("button",{name:"Sign in to Cloud Sync"}).click();
  await page.getByRole("button",{name:"Cancel Cloud Sync sign-in"}).click();
  await expect(page.getByText("Signed out",{exact:true})).toBeVisible();
  await page.evaluate(() => { window.fixtureSettings.cloud_sync = { state:"expired" }; });
  await page.clock.runFor(2100);
  await expect(page.getByText("Sign-in expired")).toBeVisible();
  await page.getByRole("button",{name:"Sign in to Cloud Sync"}).click();
  await page.evaluate(() => { window.fixtureSettings.cloud_sync = {state:"signed_in"}; });
  await page.clock.runFor(2100);
  await page.getByRole("button",{name:"Sign out of Cloud Sync"}).click();
  await expect(page.getByText("Signed out",{exact:true})).toBeVisible();
  expect(await operations(page,"relay_owner_sign_in")).toHaveLength(0);
  expect(await operations(page,"set_settings")).toHaveLength(0);
  await page.getByText("Start at login").scrollIntoViewIfNeeded();
  expect(await page.locator(".content").evaluate(node=>node.scrollTop)).toBeGreaterThan(0);
  expect((await page.locator("header").boundingBox()).y).toBe(2);
});

test("the Cloud Sync row names the current account and opens the fixed account link", async ({ page }) => {
  await page.clock.install();
  await page.setViewportSize({ width: 460, height: 370 });
  const name = "synthetic-account-name-".repeat(6);
  const other = "other-account";
  await fixture(page, "settings", { settings: { cloud_sync: { state: "signed_in" } } });
  const row = page.getByRole("region", { name: "Cloud Sync" });
  const show = async (cloud_sync) => {
    await page.evaluate((value) => { window.fixtureSettings.cloud_sync = value; }, cloud_sync);
    await page.clock.runFor(2100);
  };
  await expect(row.getByText("Signed in", { exact: true })).toBeVisible();

  await show({ state: "signed_in", username: name });
  const label = row.getByTitle(name, { exact: true });
  await expect(label).toHaveText(name);
  expect(await label.evaluate((node) => [node.scrollWidth > node.clientWidth, node.clientHeight])).toEqual([true, 18]);
  const view = row.getByRole("button", { name: "View account", exact: true });
  const signOut = row.getByRole("button", { name: "Sign out of Cloud Sync", exact: true });
  await view.focus();
  await page.keyboard.press("Enter");
  expect((await operations(page, "view_account")).map((call) => call.params)).toEqual([{}]);
  await page.keyboard.press("Tab");
  await expect(signOut).toBeFocused();
  const tooltip = signOut.getByText("Sign out of Cloud Sync", { exact: true });
  await expect(tooltip).toBeVisible();
  const [tip, body] = [await tooltip.boundingBox(), await page.locator(".content").boundingBox()];
  expect(tip.y).toBeGreaterThanOrEqual(body.y);
  expect(tip.x + tip.width).toBeLessThanOrEqual(body.x + body.width);

  await show({ state: "signed_in" });
  await expect(row.getByText(name)).toHaveCount(0);
  await show({ state: "signed_in", username: other });
  await expect(row.getByText(other)).toBeVisible();
  await signOut.click();
  await expect(row.getByText("Signed out", { exact: true })).toBeVisible();
  await expect(page.getByText(other)).toHaveCount(0);
});

test("a name read before a vault lock does not return after unlock", async ({ page }) => {
  await fixture(page, "settings", { holdMethods: ["get_settings"], settings: { cloud_sync: { state: "signed_in", username: "old-account" } } });
  await page.evaluate(() => window.releaseReply("get_settings"));
  await expect(page.getByText("old-account")).toBeVisible();
  await page.getByRole("button", { name: "Lock vault", exact: true }).click();
  await expect(page.getByText("old-account")).toHaveCount(0);
  await page.getByLabel("Master password", { exact: true }).fill("synthetic-master-password");
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await page.getByRole("button", { name: "Settings", exact: true }).click();
  await expect(page.getByText("Checking sign-in…")).toBeVisible();
  await expect(page.getByText("old-account")).toHaveCount(0);
});

test("the last action of each long view stays reachable by keyboard below the fixed header", async ({ page }) => {
  const reachLast = async (locator) => {
    await locator.focus();
    await expect(locator).toBeInViewport({ ratio: 1 });
    expect((await page.locator("header").boundingBox()).y).toBe(2);
  };
  for (const height of [370, 260]) {
    await page.setViewportSize({ width: 460, height });
    await fixture(page, "settings", { autostartSupported: true, status: { ...relayCapable, touch_id_supported: true } });
    await reachLast(page.getByRole("switch", { name: "Start at login" }));
    await fixture(page, "settings");
    await page.getByRole("button", { name: "Change vault password" }).click();
    const content = page.locator(".content");
    if (height === 370) expect(await content.evaluate((node) => node.scrollHeight - node.clientHeight)).toBe(0);
    await reachLast(page.getByRole("button", { name: "Cancel", exact: true }));
    await fixture(page, "settings", { status: relayCapable, relay: { status: relayReady, ...relayRequests } });
    await page.getByRole("button", { name: /owner approvals/ }).click();
    const decisions = page.getByRole("region", { name: "Critical request" }).locator(".actions button");
    await expect(decisions).toHaveCount(2);
    await expect(decisions.first()).toBeVisible();
    const boxes = await decisions.evaluateAll((nodes) => nodes.map((node) => {
      const { x, y, right } = node.getBoundingClientRect();
      const row = node.parentElement.getBoundingClientRect();
      return { y, fits: x >= row.left && right <= row.right && node.scrollWidth <= node.clientWidth };
    }));
    expect(new Set(boxes.map(({ y }) => y)).size).toBe(1);
    expect(boxes.every(({ fits }) => fits)).toBe(true);
    await reachLast(page.getByRole("button", { name: "Remove metadata for synthetic-old-key", exact: true }));
  }
});

test("owner availability changes do not disable the paired requester", async ({ page }) => {
  await page.clock.install();
  await fixture(page, "settings", { settings: { relay: { role: "requester", enabled: true, project: "demo" } } });
  for (const [presence, message] of [["offline", /Main device is offline/], ["expired", /Main device is signed out/],
    ["locked", /Unlock the main device/], ["unavailable", /Cannot verify/], ["online", /Paired for demo/]]) {
    await page.evaluate(value => { window.fixtureSettings.relay.presence = value; }, presence);
    await page.clock.runFor(2100);
    await expect(page.getByText(message)).toBeVisible();
    await expect(page.getByRole("switch", { name: "Send requests to main device" })).toBeChecked();
  }
  expect(await operations(page, "set_settings")).toHaveLength(0);
});

test("interactive requester keys alone do not claim a pairing", async ({ page }) => {
  await fixture(page, "settings", { settings: { relay: { role: "requester", enabled: true, project: null } } });
  await expect(page.getByText(/Pairing not confirmed/)).toBeVisible();
  await page.getByRole("switch", { name: "Send requests to main device" }).click();
  await expect(page.getByText("Paused. Pairing not confirmed.")).toBeVisible();
  await expect(page.getByText(/Still paired/)).toHaveCount(0);
});

test("a paired device can pause and resume without a local vault or Cloud Sync login",async({page})=>{
  await fixture(page,"settings",{status:{initialized:false,session_active:false},settings:{relay:{role:"requester",enabled:true,project:"demo"}}});
  const toggle=page.getByRole("switch",{name:"Send requests to main device"});
  await expect(toggle).toBeChecked();
  await toggle.click();
  await expect(page.getByText(/Still paired/)).toBeVisible();
  await toggle.click();
  await expect(toggle).toBeChecked();
  expect((await operations(page,"set_settings")).map(c=>c.params)).toEqual([{relay_enabled:false},{relay_enabled:true}]);
  expect(await operations(page,"cloud_sync_sign_in")).toHaveLength(0);
});

for (const [view, method] of [["settings", "enroll_touch_id"], ["unlock", "enable_touch_id"]]) {
  test(`Touch ID setup from ${view} waits for one scan and returns to an empty form on decline`, async ({ page }) => {
    await page.setViewportSize({ width: 460, height: 370 });
    await fixture(page, view, {
      status: { touch_id_supported: true, touch_id_available: view === "unlock", touch_id_enabled: false },
      holdMethods: [method], declineScan: method,
    });
    await page.getByRole("switch", { name: view === "settings" ? "Touch ID" : "Enable Touch ID" }).click();
    const password = page.getByLabel("Master password", { exact: true });
    await password.fill("synthetic-only");
    expect(await operations(page, method)).toHaveLength(0);
    await page.getByRole("button", { name: view === "settings" ? "Enable Touch ID" : "Unlock", exact: true }).click();
    const waiting = page.getByRole("heading", { name: "Waiting for Touch ID" });
    await expect(waiting).toBeFocused();
    await expect(waiting).toBeInViewport();
    await expect(page.getByRole("status")).toContainText("sensor");
    await expect(page.getByRole("status")).not.toContainText(/passphrase|master password/i);
    await expect(password).toBeHidden();
    await expect(password).toHaveValue("");
    await page.keyboard.press("Enter");
    await page.keyboard.press("Escape");
    await expect(waiting).toBeVisible();
    await page.evaluate((method) => window.releaseReply(method), method);
    await expect(page.getByRole("alert")).toHaveText("Synthetic scan declined");
    await expect(password).toBeEnabled();
    await expect(password).toHaveValue("");
    await expect(waiting).toHaveCount(0);
    expect(await operations(page, method)).toHaveLength(1);
    for (const other of ["unlock_touch_id", "unlock_passphrase", "unlock"]) expect(await operations(page, other)).toHaveLength(0);
  });
}

test("enabling Touch ID at unlock enters the vault after a single successful request", async ({ page }) => {
  await fixture(page, "unlock", { status: { ...touchLocked, touch_id_enabled: false }, holdMethods: ["enable_touch_id"] });
  await page.getByRole("switch", { name: "Enable Touch ID" }).click();
  await page.getByLabel("Master password", { exact: true }).fill("synthetic-only");
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Waiting for Touch ID" })).toBeVisible();
  await page.evaluate(() => window.releaseReply("enable_touch_id"));
  await expect(page.getByRole("button", { name: "Lock vault" })).toBeEnabled();
  await expect(page.getByRole("heading", { name: "Waiting for Touch ID" })).toHaveCount(0);
  expect(await operations(page, "enable_touch_id")).toHaveLength(1);
  expect(await operations(page, "unlock_touch_id")).toHaveLength(0);
});

test("the Touch ID switch asks for setup before changing enrollment",async({page})=>{
  await fixture(page,"settings",{status:{touch_id_supported:true,touch_id_enabled:false}});
  const toggle=page.getByRole("switch",{name:"Touch ID"});
  await toggle.click();
  await expect(page.getByRole("heading",{name:"Set up Touch ID"})).toBeVisible();
  const [cancel,enable]=await Promise.all(["Cancel","Enable Touch ID"].map(name=>page.getByRole("button",{name,exact:true}).boundingBox()));
  expect(cancel.y).toBe(enable.y);
  expect(await operations(page,"enable_touch_id")).toHaveLength(0);
  await page.getByLabel("Master password",{exact:true}).fill("synthetic-only");
  await page.getByRole("button",{name:"Enable Touch ID"}).click();
  await expect(toggle).toBeChecked();
  expect(await operations(page,"enroll_touch_id")).toHaveLength(1);
  expect(await operations(page,"enable_touch_id")).toHaveLength(0);
  await toggle.click();
  await expect(toggle).not.toBeChecked();
  expect(await operations(page,"disable_touch_id")).toHaveLength(1);
});

test("an in-progress enrollment displays a comparison code and cannot route", async ({ page }) => {
  await fixture(page, "settings", { status: { initialized: false, session_active: false },
    settings: { relay: { role: "pairing", code: "ABCD2345EFGH6789" } } });
  await expect(page.getByText("ABCD-2345-EFGH-6789")).toBeVisible();
  await expect(page.getByRole("switch", { name: "Send requests to main device" })).toBeDisabled();
  await expect(page.getByText("Owner approvals")).toHaveCount(0);
});

test("renewal keeps the current relay switch and comparison code together", async ({ page }) => {
  await fixture(page, "settings", { settings: {
    relay: { role: "requester", enabled: true, project: "demo", code: "ABCD2345EFGH6789" },
  } });
  const toggle = page.getByRole("switch", { name: "Send requests to main device" });
  const code = page.getByText("ABCD-2345-EFGH-6789");
  await expect(code).toBeVisible();
  await expect(toggle).toBeChecked();
  await toggle.click();
  await expect(page.getByText(/Still paired/)).toBeVisible();
  await expect(code).toBeVisible();
  await toggle.click();
  await expect(toggle).toBeChecked();
  await expect(page.getByText(/Turns on after approval/)).toHaveCount(0);
});

test("a failed pause shows the confirmed routing state", async ({ page }) => {
  await fixture(page, "settings", { failMethod: "set_settings",
    settings: { relay: { role: "requester", enabled: true, project: "demo" } } });
  const toggle = page.getByRole("switch", { name: "Send requests to main device" });
  await toggle.click();
  await expect(toggle).toBeChecked();
  await expect(page.getByText("Could not pause. Requests still go to the main device.")).toBeVisible();
});

test("failed Touch ID setup stays off when returning to settings", async ({ page }) => {
  await fixture(page, "settings", { failMethod: "enroll_touch_id", status: { touch_id_supported: true } });
  const toggle = page.getByRole("switch", { name: "Touch ID" });
  await toggle.click();
  await page.getByLabel("Master password", { exact: true }).fill("synthetic-only");
  await page.getByRole("button", { name: "Enable Touch ID" }).click();
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(toggle).not.toBeChecked();
  await expect(page.getByText("Setup did not finish. Touch ID is off.")).toBeVisible();
});

test("a relay import needs an explicit owner destination and one decision", async ({ page }) => {
  const offer = { id: "offer", tier: "import", agent: "Build device", device: "abc123", project: "source", keys: ["DB_URL", "API_KEY"], value: "must-not-render" };
  await fixture(page, "intake", {
    status: { ...relayCapable, relay_pending: true },
    projects: [{ name: "destination" }, { name: "other" }],
    relay: { status: relayReady, approvals: [offer] },
  });
  const card = page.getByRole("region", { name: "Import credentials" });
  await expect(card).toContainText("Build device · abc123");
  await expect(card).toContainText("source");
  await expect(card).toContainText("DB_URL, API_KEY");
  await expect(card).not.toContainText("must-not-render");
  const approve = card.getByRole("button", { name: "Approve import" });
  await expect(approve).toBeDisabled();
  const project = card.getByLabel("Save to project");
  const partition = card.getByLabel("Partition", { exact: true });
  await project.selectOption("other");
  await partition.selectOption("default");
  await project.selectOption("destination");
  await expect(approve).toBeDisabled();
  await partition.selectOption("default");
  await approve.click();
  await expect.poll(async () => (await operations(page, "relay_decide_approval")).map(call => call.params))
    .toEqual([{ id: "offer", decision: "allow", project: "destination", partition: "default", destination_confirmed: true }]);
  await expect(page.getByRole("status")).toHaveText("Import saved");
});
