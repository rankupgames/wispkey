import assert from "node:assert/strict";
import { test } from "node:test";
import { createSession, loadController, loadRenderer } from "./controllers.mjs";

const { createConfirmation } = await loadController("confirmation");
const render = await loadRenderer("Confirmation");

test("the waiting screen shows the pending action and only the next method", () => {
  const html = (step, next) => render({ confirmation: { screen: { label: "Use <synthetic>", step, next } } });
  for (const next of ["passphrase", "master"]) {
    const waiting = html("touch", next);
    assert.match(waiting, /role="status"/);
    assert.match(waiting, /Waiting for Touch ID/);
    assert.match(waiting, /Use &lt;synthetic(?:>|&gt;)/);
    assert.match(waiting, next === "passphrase" ? /approval passphrase/ : /master password/);
    assert.doesNotMatch(waiting, /<input|<button/);
  }
  const phrase = html("passphrase");
  assert.match(phrase, /type="password"/);
  assert.match(phrase, /Approval passphrase/);
  assert.match(phrase, /Use master password/);
  assert.match(phrase, /Cancel/);
  const master = html("master");
  assert.match(master, /Master password/);
  assert.doesNotMatch(master, /passphrase|Use master password/);
  assert.doesNotMatch(html("checking"), /<input|<button/);
});

const ok = { ok: true, result: { accepted: true } };
const declined = { ok: false, error: { code: "touch_id_declined" } };
const tick = () => new Promise((resolve) => setImmediate(resolve));
function fixture(flags = {}, replies = []) {
  const status = { touch_id_enabled: true, touch_id_supported: true, touch_id_available: true, approval_passphrase_set: true,
    passphrase_unlock_enabled: false, session_active: true, ...flags };
  const calls = [];
  const request = async (method, params) => {
    calls.push({ method, params });
    return replies.shift() ?? ok;
  };
  const session = createSession({ request, cancelPending() {} });
  const flow = createConfirmation({ session, request, vault: () => status });
  const item = (current = () => true) => flow.confirmItem("relay_decide_approval", { id: "test", decision: "allow" },
    "Review\u202E the\ncredential", current);
  return { flow, calls, item, session, status };
}

test("Touch ID setup ignores a late reply after a lock or a closed tray", async () => {
  for (const method of ["enroll_touch_id", "enable_touch_id"]) {
    const unlocked = method === "enroll_touch_id";
    const scan = Promise.withResolvers();
    const { flow, session, status, calls, item } = fixture({
      session_active: unlocked, touch_id_enabled: false, passphrase_unlock_enabled: true,
    }, [scan.promise]);
    const params = { password: "synthetic-only" };
    const setup = flow.setupTouchId(method, params);
    assert.equal(flow.screen.step, "touch");
    assert.equal(flow.screen.next, undefined);
    assert.doesNotMatch(JSON.stringify(flow.screen), /synthetic-only/);
    assert.equal(await item(), null);
    if (unlocked) status.session_active = false;
    else session.invalidate();
    flow.check();
    assert.equal(flow.screen, null);
    scan.resolve(ok);
    assert.equal(await setup, null);
    assert.deepEqual(calls, [{ method, params }]);
  }
});

test("a declined scan offers the configured phrase then master, and each new request starts with Touch ID", async () => {
  const { flow, calls, item } = fixture({}, [declined, ok, ok]);
  const first = item();
  assert.equal(flow.screen.step, "touch");
  assert.equal(flow.screen.next, "passphrase");
  assert.equal(flow.screen.label, "Review thecredential");
  assert.deepEqual(calls[0].params, { id: "test", decision: "allow" });
  await tick();
  assert.equal(flow.screen.step, "passphrase");
  flow.useMaster();
  await tick();
  assert.equal(flow.screen.step, "master");
  flow.submit("synthetic");
  flow.submit("ignore duplicate");
  assert.equal(await first, ok);
  assert.deepEqual(calls[1].params, { id: "test", decision: "allow", master_password: "synthetic" });
  assert.equal(flow.screen, null);
  const second = item();
  assert.equal(flow.screen.step, "touch");
  assert.equal(await second, ok);
  assert.equal(calls.length, 3);
  assert.deepEqual(calls[2].params, calls[0].params);
});

test("unavailable or disabled Touch ID starts at the first configured password", async () => {
  for (const flag of ["touch_id_enabled", "touch_id_supported"]) {
    for (const phrase of [true, false]) {
      const { flow, calls, item } = fixture({ [flag]: false, approval_passphrase_set: phrase });
      const result = item();
      assert.equal(flow.screen.step, phrase ? "passphrase" : "master");
      assert.equal(calls.length, 0);
      flow.submit("");
      assert.equal(calls.length, 0);
      flow.submit("synthetic");
      assert.equal(await result, ok);
      assert.deepEqual(calls[0].params, { id: "test", decision: "allow",
        [phrase ? "approval_passphrase" : "master_password"]: "synthetic" });
    }
  }
});

test("a decline never counts as approval and only a decline allows manual fallback", async () => {
  const { flow, calls, item } = fixture({ approval_passphrase_set: false }, [declined]);
  const result = item();
  await tick();
  assert.equal(flow.screen.step, "master");
  flow.cancel();
  assert.equal(await result, null);
  assert.equal(calls.length, 1);
  for (const code of ["unavailable", "locked", "not_found", "rejected", "timeout"]) {
    const error = { ok: false, error: { code } };
    const path = fixture({}, [error]);
    assert.equal(await path.item(), error);
    assert.equal(path.flow.screen, null);
    assert.equal(path.calls.length, 1);
  }
});

test("lost sessions, closed prompts and expired reviews cannot submit or switch late", async () => {
  const scan = Promise.withResolvers();
  const { flow, calls, item, session } = fixture({}, [scan.promise]);
  const result = item();
  assert.equal(await item(), null);
  session.invalidate();
  flow.check();
  scan.resolve(declined);
  assert.equal(await result, null);
  assert.equal(flow.screen, null);
  assert.equal(calls.length, 1);
  for (const close of ["clear", "expire", "lock"]) {
    let live = true;
    const path = fixture({ touch_id_enabled: false });
    const answer = path.item(() => live);
    if (close === "clear") path.flow.clear();
    if (close === "expire") live = false;
    if (close === "lock") path.session.invalidate();
    path.flow.submit("must not send");
    assert.equal(await answer, null);
    assert.equal(path.calls.length, 0);
    assert.equal(path.flow.screen, null);
  }
});

test("only a locked vault offers its first enabled unlock method", () => {
  const { flow, status } = fixture({ passphrase_unlock_enabled: true });
  assert.equal(flow.preferredUnlock, null);
  status.session_active = false;
  assert.equal(flow.preferredUnlock, "Touch ID");
  status.touch_id_available = false;
  assert.equal(flow.preferredUnlock, "approval passphrase");
  status.touch_id_available = true;
  status.touch_id_supported = false;
  assert.equal(flow.preferredUnlock, "approval passphrase");
  status.passphrase_unlock_enabled = false;
  assert.equal(flow.preferredUnlock, null);
});

test("a locked vault blocks new and pending item confirmations before sending input", async () => {
  const { flow, item, calls, status } = fixture({ touch_id_enabled: false });
  const pending = item();
  status.session_active = false;
  flow.submit("synthetic-password");
  assert.equal(await pending, null);
  assert.equal(await item(), null);
  assert.equal(flow.screen, null);
  assert.deepEqual(calls, []);
});

test("an approval passphrase cannot unlock until explicitly enabled", async () => {
  for (const enabled of [false, true]) {
    const { flow, calls } = fixture({ session_active: false, passphrase_unlock_enabled: enabled }, [declined]);
    const result = flow.unlock();
    assert.deepEqual(calls, [{ method: "unlock_touch_id", params: {} }]);
    await tick();
    assert.equal(flow.screen.step, enabled ? "passphrase" : "master");
    flow.submit("synthetic");
    assert.equal(await result, ok);
    assert.deepEqual(calls[1], enabled
      ? { method: "unlock_passphrase", params: { approval_passphrase: "synthetic" } }
      : { method: "unlock", params: { password: "synthetic" } });
  }
});

test("a wrong unlock phrase is cleared and never reused as the master password", async () => {
  const { flow, calls } = fixture({ session_active: false, touch_id_enabled: false, passphrase_unlock_enabled: true },
    [{ ok: false, error: { code: "unauthorized" } }]);
  const result = flow.unlock();
  flow.submit("synthetic-wrong");
  await tick();
  assert.equal(flow.screen.step, "passphrase");
  assert.ok(flow.screen.message && !JSON.stringify(flow.screen).includes("synthetic-wrong"));
  flow.useMaster();
  await tick();
  assert.equal(flow.screen.step, "master");
  assert.equal(flow.screen.message, "");
  assert.equal(calls.length, 1);
  flow.submit("synthetic-right");
  assert.equal(await result, ok);
  assert.deepEqual(calls[1], { method: "unlock", params: { password: "synthetic-right" } });
});

test("signing requires a master password when Touch ID is unavailable and stops on decline", async () => {
  const sign = flow => flow.confirmItem("agent_run_decide", { id: "sign-test", decision: "allow" }, "Sign", () => true);
  const manual = fixture({ touch_id_supported: false });
  const pending = sign(manual.flow);
  assert.equal(manual.flow.screen.step, "master");
  manual.flow.submit("synthetic-only");
  assert.equal(await pending, ok);
  assert.equal(manual.calls[0].params.master_password, "synthetic-only");
  const biometric = fixture({}, [declined]);
  const scan = sign(biometric.flow);
  assert.equal(biometric.flow.screen.next, undefined);
  assert.equal(await scan, declined);
  assert.equal(biometric.calls.length, 1);
  assert.equal(biometric.flow.screen, null);
});
