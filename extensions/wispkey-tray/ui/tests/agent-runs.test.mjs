// Runs the agent run controller against synthetic owner replies.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createSession, loadController } from "./controllers.mjs";

const { createAgentRuns } = await loadController("agent-runs");
const ok = (result) => ({ ok: true, result });
const pending = (changes) => ({ id: "run-one", runner: "synthetic-runner", runner_id: "runner-id", project: "source", partition: "default",
  bundle: "synthetic-bundle", alternative: "primary", method: "GET", origin: "https://api.example.test", state: "pending",
  expires: Math.floor(Date.now() / 1000) + 600, ...changes });

async function open({ run = pending(), confirm } = {}) {
  const owner = { runs: [run], sent: [], confirmed: [] };
  const request = async (method, params) => {
    if (method === "agent_run_list") return ok({ runs: owner.runs });
    owner.sent.push({ method, params });
    const state = method === "agent_run_revoke" ? "revoked" : params.decision === "deny" ? "denied" : "starting";
    owner.runs = state === "denied" ? [] : owner.runs.map((item) => ({ ...item, state }));
    return ok({ id: params.id, state });
  };
  const feedback = { message: "", notice: "" };
  const session = createSession({ request, cancelPending() {} });
  const confirmItem = async (method, params, label, isCurrent) => {
    assert.equal(session.busy, true);
    owner.confirmed.push({ method, params, label });
    return confirm ? confirm({ owner, session, runs, isCurrent }) : request(method, params);
  };
  const runs = createAgentRuns({ session, request, feedback, confirmItem,
    fail: (response) => { feedback.message = response.error.message; } });
  await runs.load(run.id);
  return { owner, session, runs, feedback };
}

test("an allowed run is confirmed once with metadata only", async () => {
  const { owner, session, runs } = await open();
  await Promise.all([runs.decide("allow"), runs.decide("allow"), runs.decide("deny")]);
  const params = { id: "run-one", decision: "allow" };
  assert.deepEqual(owner.confirmed, [{ method: "agent_run_decide", params,
    label: "Allow synthetic-runner to use synthetic-bundle on https://api.example.test" }]);
  assert.deepEqual(owner.sent, [{ method: "agent_run_decide", params }]);
  assert.equal(runs.selected.state, "starting");
  assert.equal(session.busy, false);
});

test("denying or revoking a run needs no confirmation", async () => {
  const denied = await open();
  await denied.runs.decide("deny");
  assert.deepEqual(denied.owner.sent, [{ method: "agent_run_decide", params: { id: "run-one", decision: "deny" } }]);
  assert.equal(denied.feedback.notice, "Agent run denied.");
  assert.equal(denied.runs.selected, undefined);

  const active = await open({ run: pending({ state: "active" }) });
  await active.runs.decide("allow");
  assert.equal(active.owner.sent.length, 0);
  await active.runs.decide("revoke");
  assert.deepEqual(active.owner.sent, [{ method: "agent_run_revoke", params: { id: "run-one" } }]);
  assert.equal(active.runs.selected.state, "revoked");
  assert.equal(denied.owner.confirmed.length + active.owner.confirmed.length, 0);
});

test("a cancelled or unavailable confirmation keeps the run pending", async () => {
  const missing = { ok: false, error: { code: "not_enrolled", message: "No confirmation method" } };
  for (const [reply, message] of [[null, ""], [missing, "No confirmation method"]]) {
    const { owner, session, runs, feedback } = await open({ confirm: () => reply });
    await runs.decide("allow");
    assert.equal(owner.confirmed.length, 1);
    assert.equal(owner.sent.length, 0);
    assert.equal(runs.selected.state, "pending");
    assert.equal(feedback.message, message);
    assert.equal(session.busy, false);
  }
});

test("a confirmation covers only the reviewed run in its session", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1000000 });
  const replace = (changes) => async ({ owner, runs }) => {
    owner.runs = owner.runs.map((run) => ({ ...run, ...changes }));
    await runs.load();
  };
  const changes = {
    "changed origin": replace({ origin: "https://other.example.test" }),
    "changed expiry": replace({ expires: 5000 }),
    "changed state": replace({ state: "revoked" }),
    "other selection": ({ runs }) => runs.select(null),
    "new session": ({ session }) => session.invalidate(),
    "closed view": ({ runs }) => runs.clearPrivate(),
    "expired": () => t.mock.timers.tick(600000),
  };
  for (const [name, change] of Object.entries(changes)) {
    const { owner, runs } = await open({ confirm: async (context) => {
      await context.runs.load();
      assert.equal(context.isCurrent(), true, name);
      await change(context);
      assert.equal(context.isCurrent(), false, name);
      return null;
    } });
    await runs.decide("allow");
    assert.equal(owner.confirmed.length, 1, name);
    assert.equal(owner.sent.length, 0, name);
  }
});

test("an expired run never opens a confirmation", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1000000 });
  const { owner, runs, feedback } = await open();
  t.mock.timers.tick(600000);
  await runs.decide("allow");
  assert.equal(owner.confirmed.length, 0);
  assert.equal(owner.sent.length, 0);
  assert.equal(feedback.message, "This run expired or is no longer pending.");
});

test("signing reviews bind the complete digest and key without sending them as approval", async () => {
  const run = pending({ id: "sign-one", method: "SIGN", key_id: "key-id", credential: "test-key", bytes: 4097, sha256: "a".repeat(64) });
  const { owner, runs } = await open({ run });
  await runs.decide("allow");
  assert.match(owner.confirmed[0].label, /test-key/);
  assert.ok(owner.confirmed[0].label.includes(run.sha256));
  assert.deepEqual(owner.sent[0].params, { id: "sign-one", decision: "allow" });
  assert.equal((await open({ run: { ...run, sha256: "bad" } })).runs.selected, undefined);
});

test("a changed digest invalidates a signing confirmation", async () => {
  const run = pending({ id: "sign-change", method: "SIGN", key_id: "key-id", credential: "test-key", bytes: 12, sha256: "a".repeat(64) });
  const { runs, owner } = await open({ run, confirm: async ({ owner, runs, isCurrent }) => {
    assert.equal(isCurrent(), true);
    owner.runs = [{ ...run, sha256: "b".repeat(64) }];
    await runs.load();
    assert.equal(isCurrent(), false);
    return null;
  } });
  await runs.decide("allow");
  assert.equal(owner.sent.length, 0);
});
