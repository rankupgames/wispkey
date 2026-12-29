// Run from the disposable workspace prepared by local.py. The page uses the real
// owner socket. Only window resizing and the updater belong to the absent GUI.
import assert from "node:assert/strict";
import { execFile, execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { existsSync, lstatSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { createConnection } from "node:net";
import { join } from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";
import fixture from "./local-vault.json" with { type: "json" };

const root = realpathSync(process.env.HOME);
const cli = realpathSync(process.env.WISPKEY_PROOF_CLI);
const deviceBuild = cli === join(root, "devices", "wispkey");
assert.ok(deviceBuild || cli === join(root, "wispkey"));
assert.equal(realpathSync(process.cwd()), join(root, "cloud", "tray"));
assert.equal(realpathSync(process.env.WISPKEY_VAULT_PATH), join(root, "vault"));
assert.equal(realpathSync(process.env.TMPDIR), root);
assert.equal(process.env.WISPKEY_PROTECTOR, "file");
const html = readFileSync(new URL("./index.html", import.meta.url), "utf8");
const methods = new Set([
  "status", "initialize", "lock", "unlock", "list_projects", "list_partitions", "list_credentials",
  "add_credential", "rotate_credential", "remove_credential", "get_settings", "relay_status",
  "relay_set_approval_passphrase", "enable_passphrase_unlock", "unlock_passphrase", "disable_passphrase_unlock",
  "agent_run_list", "agent_run_decide", "agent_run_revoke",
]);

function exchange(endpoint, request) {
  return new Promise((resolve, reject) => {
    const socket = createConnection(endpoint);
    let line = "";
    socket.setTimeout(30000, () => socket.destroy(new Error("Owner reply timeout")));
    socket.on("error", reject);
    socket.on("connect", () => socket.write(JSON.stringify(request) + "\n"));
    socket.setEncoding("utf8").on("data", (data) => {
      line += data;
      if (line.includes("\n")) {
        socket.end();
        resolve(line);
      }
    });
    socket.on("end", () => reject(new Error("Missing owner reply")));
  });
}

async function desktop(t) {
  const vault = mkdtempSync(join(root, "desk"));
  const env = { ...process.env, WISPKEY_VAULT_PATH: vault };
  const secret = () => randomBytes(24).toString("hex");
  const master = secret(), phrase = secret(), value = secret();
  const markers = [master, phrase, value];
  const checkOutput = (text) => {
    for (const marker of markers) assert.ok(!text.includes(marker), "Private value in response");
    return JSON.parse(text);
  };
  const run = (args, input) => execFileSync(cli, args, {
    env, input, cwd: vault, stdio: "pipe", encoding: "utf8", timeout: 30000,
  });
  const version = /^wispkey (\d+\.\d+\.\d+-dev)$/.exec(run(["--version"]).trim())?.[1];
  assert.ok(version, "Expected a development CLI");
  const owner = spawn(cli, ["tray", "--ipc-only"], { env, cwd: vault, stdio: "ignore" });
  const exited = once(owner, "exit");
  let browser;
  t.after(async () => {
    try { await browser?.close(); }
    finally {
      if (owner.exitCode === null) owner.kill();
      await exited;
    }
  });

  const endpoint = join(vault, "owner.sock");
  const metadata = join(vault, "owner.json");
  const deadline = Date.now() + 15000;
  while (!existsSync(metadata) || !existsSync(endpoint)) {
    assert.ok(Date.now() < deadline && owner.exitCode === null, "Owner did not start");
    await delay(25);
  }
  const info = JSON.parse(readFileSync(metadata, "utf8"));
  assert.ok(lstatSync(endpoint).isSocket() && info.pid === owner.pid && info.endpoint === "unix:" + endpoint);
  const status = async () => {
    const reply = checkOutput(await exchange(endpoint, { id: "status", method: "status" }));
    assert.ok(reply.ok && reply.result.owner_pid === owner.pid && reply.result.vault_path === vault);
    assert.equal(reply.result.desktop_build, version);
    return reply.result;
  };
  assert.equal((await status()).initialized, false);
  const settings = checkOutput(await exchange(endpoint, { id: "settings", method: "get_settings" }));
  assert.ok(settings.ok && settings.result.trusted_devices === deviceBuild, "Unexpected Dev build features");

  function agent(name, args = {}, denied = false) {
    const request = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } };
    const reply = checkOutput(run(["mcp", "serve"], JSON.stringify(request) + "\n"));
    assert.ok(reply.id === 1 && !reply.error && reply.result);
    assert.equal(reply.result.isError ?? false, denied, name);
    const text = reply.result.content[0].text;
    if (denied || name === "wispkey_list") assert.ok(!text.includes("wk_"), "Unexpected capability");
    return text;
  }

  browser = await chromium.launch({ headless: true });
  const page = await browser.newPage({ offline: true, serviceWorkers: "block", viewport: { width: 460, height: 370 } });
  const errors = [];
  page.on("pageerror", () => errors.push("page error"));
  await page.route("**/*", (route) => { errors.push("network request"); return route.abort(); });
  await page.exposeFunction("ownerRequest", async (body) => {
    const request = JSON.parse(body);
    if (["resize_window", "update_status"].includes(request.method)) return { id: request.id, ok: true, result: {} };
    if (!methods.has(request.method)) {
      errors.push("unsupported desktop action");
      return { id: request.id, ok: false, error: { code: "unsupported" } };
    }
    try {
      const reply = checkOutput(await exchange(endpoint, request));
      assert.equal(reply.id, request.id);
      return reply;
    } catch {
      errors.push("invalid owner reply");
      throw new Error("Invalid owner reply");
    }
  });
  const show = async () => {
    await page.goto("about:blank");
    await page.evaluate((version) => {
      window.__WISPKEY_DEV = true;
      window.__WISPKEY_DESKTOP_VERSION = version;
      window.ipc = { postMessage: async (body) => {
        const reply = await window.ownerRequest(body);
        window.__wispkeyResolve(reply.id, reply);
      } };
    }, version);
    await page.setContent(html);
  };
  const button = (name) => page.getByRole("button", { name, exact: true });
  const field = (name) => page.getByLabel(name, { exact: true }).filter({ visible: true });
  const message = (text) => page.getByText(text, { exact: true }).waitFor();
  await show();
  await field("Master password").fill(master);
  await field("Confirm password").fill(master);
  await button("Create vault").click();
  await button("Lock vault").waitFor();
  assert.equal((await status()).session_active, true);
  t.after(() => assert.equal(errors.length, 0, "Unexpected page, IPC or network activity"));
  return { agent, button, env, field, markers, master, message, page, phrase, run, show, status, value, vault };
}

test("a saved credential gives the agent only a reference that follows rotation and removal", async (t) => {
  const { agent, button, field, message, page, value } = await desktop(t);
  const name = fixture.owner;
  await button("Add credential").click();
  await field("Name").fill(name);
  await field("Allowed hosts").fill(fixture.host);
  await field("Secret").fill(value);
  await page.getByRole("checkbox", { name: /^Save to/ }).check();
  await button("Save").click();
  await message("Saved");
  assert.ok((await field("Secret").inputValue()) === "");
  assert.deepEqual(JSON.parse(agent("wispkey_list")).credentials.map((item) => item.name), [name]);

  const token = () => {
    const ref = agent("wispkey_get_token", { name }).match(/\bwk_\S+/)?.[0];
    assert.ok(ref);
    return ref;
  };
  const original = token();
  await button("Credentials").click();
  await button("Rotate token for " + name).click();
  assert.ok(token() === original);
  await button("Rotate token").click();
  await message("Token rotated");
  assert.ok(token() !== original);
  await button("Remove " + name).click();
  await button("Remove credential").click();
  await message("Credential removed");
  assert.ok(agent("wispkey_get_token", { name }, true).includes("not found"));
});

test("the owner sees an agent-created item and the agent cannot obtain a critical reference", async (t) => {
  const { agent, button, page, run, value } = await desktop(t);
  const created = JSON.parse(agent("wispkey_set", {
    name: fixture.agent, type: "api_key", value, hosts: fixture.host,
  }));
  assert.ok(created.action === "created" && created.wisp_token.startsWith("wk_"));
  run(["add", fixture.critical, "--ring", "critical", "--type", "api_key", "--value-file", "-"], value);
  assert.ok(agent("wispkey_get_token", { name: fixture.critical }, true).includes("critical"));
  await button("Credentials").click();
  await button("Copy token for " + fixture.agent).waitFor();
  await button("Remove " + fixture.critical).waitFor();
  const disclosure = process.platform === "darwin" && deviceBuild;
  assert.equal(await button("Reveal secret for " + fixture.critical).count(), disclosure ? 1 : 0);
  assert.equal(await button("Copy secret for " + fixture.critical).count(), disclosure ? 1 : 0);
  assert.equal(await button("Copy token for " + fixture.critical).count(), disclosure ? 0 : 1);
  const content = await page.content();
  assert.ok(!content.includes(value) && !content.includes(created.wisp_token));
});

function enrolledRunner(t, { env, markers, run, value, vault }) {
  const { credential, account, bundle, alternative, worker } = fixture.run;
  const origin = "https://" + fixture.host;
  const json = (...args) => JSON.parse(run(["--format", "json", ...args]));
  run(["add", credential, "--ring", "routine", "--hosts", fixture.host, "--value-file", "-"], value);
  const { auth } = json("auth", "register", credential, "--project", "default", "--origin", origin,
    "--provider", "fixture", "--account", account, "--provider-expiry", "unknown",
    "--use-until", new Date(Date.now() + 3600000).toISOString());
  writeFileSync(join(vault, "bundle.json"), JSON.stringify({
    name: bundle, project: "default", partition: "personal", account,
    alternatives: [{ name: alternative, members: [{ auth_id: auth.id, revision: auth.revision, role: "token" }] }],
  }), { mode: 0o600, flag: "wx" });
  run(["auth", "bundle", "set", "--file", "bundle.json"]);
  const runner = json("instance", "enroll", worker, "--session-only", "--credential", credential);
  assert.ok(runner.id && runner.secret);
  markers.push(runner.secret);
  const request = () => new Promise((resolve) => {
    const child = execFile(cli, ["--format", "json", "instance", "session", "start", worker,
      "--project", "default", "--partition", "personal", "--bundle", bundle, "--alternative", alternative,
      "--origin", origin, "--method", "GET", "--ttl-seconds", "600", "--request-approval"],
      { cwd: vault, env, timeout: 60000 }, (error, output, stderr) => {
        resolve({ error: !!error, denied: stderr.includes("agent run denied"),
          locked: stderr.includes("unlock the owner vault first"), output });
      });
    t.after(async () => {
      if (child.exitCode === null && child.signalCode === null) {
        child.kill();
        await once(child, "close");
      }
    });
  });
  return { json, origin, request, runner };
}

test("the agent receives only the reviewed run and the tray can revoke it", async (t) => {
  const app = await desktop(t);
  const { button, field, markers, master, message, page, run, value } = app;
  const { json, origin, request, runner } = enrolledRunner(t, app);
  const denied = request();
  await button("Deny").click();
  const refusal = await denied;
  assert.ok(refusal.error && refusal.denied && !refusal.output);
  await message("Agent run denied.");
  await button("Back").click();
  let finished = false;
  const approved = request().finally(() => { finished = true; });
  await button("Open agent runs").click();
  await page.getByRole("button", { name: /Review/ }).filter({ hasText: fixture.run.bundle }).click();
  await message(origin);
  await button("Allow this run").click();
  await field("Master password").fill(master);
  assert.equal(finished, false, "The runner must wait for fresh confirmation");
  await button("Approve").click();
  const result = await approved;
  assert.ok(!result.error && !result.output.includes(value) && !result.output.includes(runner.secret));
  const { session, capability } = JSON.parse(result.output);
  assert.ok(capability.startsWith(session.id + ".") && session.runner === runner.id);
  assert.equal(session.scope.origin, origin);
  assert.equal(json("instance", "session", "inspect", session.id).session.revoked, false);
  markers.push(capability);
  await message("Agent run active");
  await button("Revoke run").click();
  await message("Agent run revoked");
  assert.equal(json("instance", "session", "inspect", session.id).session.revoked, true);
  const audit = run(["audit", "export", "--encoding", "json"]);
  assert.ok(audit.includes("AgentRunDenied") && audit.includes("AgentRunRevoked"));
  const content = await page.content();
  for (const marker of markers) assert.ok(!audit.includes(marker) && !content.includes(marker));
});

test("an external lock clears an unfinished approval and reopening cannot issue the old run", async (t) => {
  const app = await desktop(t);
  const { button, field, master, message, status } = app;
  const { json, request } = enrolledRunner(t, app);
  const pending = request();
  await button("Allow this run").click();
  await field("Master password").fill(master);
  assert.equal(json("lock").locked, true);
  await button("Unlock").waitFor();
  assert.equal(await button("Approve").count(), 0);
  assert.ok((await field("Master password").inputValue()) === "");
  const result = await pending;
  assert.ok(result.error && result.locked && !result.output);
  await field("Master password").fill(master);
  await button("Unlock").click();
  await button("Lock vault").waitFor();
  assert.equal((await status()).agent_run_attention_id, null);
  await button("Settings").click();
  await button("Open agent runs").click();
  await message("No pending or unexpired runs");
});

test("locking stops agent access until the owner explicitly unlocks the vault", async (t) => {
  const { agent, button, field, master, message, page, phrase, show, status, vault } = await desktop(t);
  const session = () => JSON.parse(agent("wispkey_proxy_status")).session;
  await button("Settings").click();
  await button("Set up").click();
  await field("Approval passphrase").fill(phrase);
  await field("Confirm approval passphrase").fill(phrase);
  await button("Continue").click();
  await message("Cloud Relay signed out");
  await button("Back").click();
  const option = page.getByRole("switch", { name: "Unlock with approval passphrase" });
  await option.waitFor();
  assert.ok(!(await option.isChecked()) && !(await status()).passphrase_unlock_enabled);
  await option.click();
  await field("Master password").fill(master);
  await field("Approval passphrase").fill(phrase);
  await button("Enable unlock").click();
  await page.getByRole("switch", { name: "Unlock with approval passphrase", checked: true }).waitFor();
  const record = join(vault, "approval-unlock");
  assert.equal(lstatSync(record).mode & 0o077, 0);

  await button("Lock vault").click();
  await button("Unlock with approval passphrase").waitFor();
  assert.equal(session(), "locked");
  assert.ok(agent("wispkey_project_list", {}, true).includes("locked"));
  await show();
  await field("Approval passphrase").fill(master);
  await button("Unlock").click();
  await message("Incorrect approval passphrase.");
  assert.ok((await field("Approval passphrase").inputValue()) === "");
  assert.equal(session(), "locked");
  await button("Use master password").click();
  assert.ok((await field("Master password").inputValue()) === "");
  await field("Master password").fill(master);
  await button("Unlock").click();
  await button("Lock vault").waitFor();
  assert.equal(session(), "active");

  await button("Lock vault").click();
  await button("Unlock with approval passphrase").click();
  await field("Approval passphrase").fill(phrase);
  await button("Unlock").click();
  await button("Lock vault").waitFor();
  assert.equal(session(), "active");
  await button("Settings").click();
  await option.click();
  await page.getByRole("switch", { name: "Unlock with approval passphrase", checked: false }).waitFor();
  assert.ok(!existsSync(record) && !(await status()).passphrase_unlock_enabled);
});
