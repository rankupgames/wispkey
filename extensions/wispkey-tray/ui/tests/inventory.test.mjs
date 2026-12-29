import assert from "node:assert/strict";
import { test } from "node:test";
import { createSession, loadController } from "./controllers.mjs";

const { createInventory } = await loadController("inventory");
const key = { id: "key", project_id: "one", project: "build", name: "deploy", type: "api_key",
  updated_at: "2026-01-01T00:00:00Z", access_ring: "critical" };
const updated = { ...key, access_ring: "restricted" };
const list = (...credentials) => ({ ok: true, result: { credentials } });

function fixture(...reads) {
  const feedback = {};
  const request = async (method, params) => {
    if (method === "list_credentials") return reads.shift();
    assert.equal(method, "change_access_ring");
    assert.equal(params.review.id, key.id);
    assert.equal(params.review.project_id, key.project_id);
    return { ok: true, result: { access_ring: params.ring } };
  };
  const session = createSession({ request, cancelPending() {} });
  const inventory = createInventory({ session, request, feedback, isUnlocked: () => true,
    fail: (reply) => { feedback.message = reply.error.message; } });
  inventory.project = key.project;
  const change = () => inventory.credentialAction("change_access_ring", key, updated.access_ring);
  return { session, inventory, feedback, change };
}

test("native confirmation remains available without Touch ID and is never sent for a locked vault", async () => {
  const feedback = { notice: "Copied for 20 seconds" };
  const calls = [];
  const request = async (method, params) => {
    calls.push([method, params.action]);
    return { ok: true, result: { cancelled: true } };
  };
  const session = createSession({ request, cancelPending() {} });
  const credential = { ...key, native_disclosure: true };
  for (const unlocked of [true, false]) {
    const inventory = createInventory({ session, request, feedback, isUnlocked: () => unlocked });
    for (const action of ["reveal", "copy"]) {
      await inventory.credentialAction("critical_secret", credential, action);
      assert.equal(feedback.notice, "");
      assert.equal(session.busy, false);
    }
  }
  assert.deepEqual(calls, [["critical_secret", "reveal"], ["critical_secret", "copy"]]);
});

test("critical reveal and copy request distinct native confirmations and accept no value", async () => {
  const calls = [];
  const feedback = {};
  let reply = { cancelled: false };
  const request = async (method, params) => {
    calls.push({ method, params });
    return { ok: true, result: reply };
  };
  const session = createSession({ request, cancelPending() {} });
  const inventory = createInventory({ session, request, feedback, isUnlocked: () => true });
  const credential = { ...key, native_disclosure: true };
  const { type, ...review } = key;
  for (const action of ["reveal", "copy"]) {
    await inventory.credentialAction("critical_secret", credential, action);
    assert.deepEqual(calls.at(-1), { method: "critical_secret", params: { review, action } });
    assert.equal(feedback.notice, action === "copy" ? "Copied for 20 seconds" : "");
  }
  await inventory.credentialAction("critical_secret", key, "copy");
  await inventory.credentialAction("critical_secret", { ...credential, access_ring: "routine" }, "copy");
  await inventory.credentialAction("critical_secret", credential, "other");
  assert.equal(calls.length, 2);
  reply = { cancelled: true };
  await inventory.credentialAction("critical_secret", credential, "copy");
  assert.equal(feedback.notice, "");
  reply = { cancelled: false, value: "forbidden" };
  await inventory.credentialAction("critical_secret", credential, "copy");
  assert.equal(feedback.notice, "");
  assert.ok(feedback.message && !JSON.stringify(feedback).includes("forbidden"));
  assert.equal(session.busy, false);
});

test("a changed critical credential reloads the list before another review", async () => {
  const calls = [];
  const feedback = {};
  const request = async (method) => {
    calls.push(method);
    if (method === "list_credentials") return list(updated);
    return { ok: false, error: { code: "stale_review", message: "Review the credential again." } };
  };
  const session = createSession({ request, cancelPending() {} });
  const inventory = createInventory({ session, request, feedback, isUnlocked: () => true,
    fail: (reply) => { feedback.message = reply.error.message; } });
  inventory.project = key.project;
  await inventory.credentialAction("critical_secret", { ...key, native_disclosure: true }, "copy");
  assert.deepEqual(calls, ["critical_secret", "list_credentials"]);
  assert.deepEqual(inventory.credentials[0], updated);
  assert.equal(feedback.message, "Review the credential again.");
  assert.equal(feedback.notice, "");
  assert.equal(session.busy, false);
});

test("an acknowledged ring change needs the stored ring on the same project and key", async () => {
  for (const read of [list(key), list(), list({ ...updated, id: "replacement" }),
    list({ ...updated, project_id: "other" }), list({ ...updated, project: "other" }),
    list({ ...updated, name: "other" }), { ok: false, error: { message: "Read failed" } }]) {
    const { session, feedback, change } = fixture(read);
    await change();
    assert.equal(session.busy, false);
    assert.equal(feedback.mutationNotice, "");
    assert.equal(feedback.notice, "");
    assert.ok(feedback.message);
  }
});

test("a late inventory read cannot undo a confirmed ring change", async () => {
  const stale = Promise.withResolvers();
  const fresh = Promise.withResolvers();
  const { session, inventory, feedback, change } = fixture(stale.promise, fresh.promise);
  const pending = inventory.loadCredentials();
  const saving = change();
  await Promise.resolve();
  assert.equal(session.busy, true);
  assert.equal(feedback.notice, "");
  fresh.resolve(list(updated));
  await saving;
  assert.equal(session.busy, false);
  assert.equal(feedback.mutationNotice, "Access ring changed");
  stale.resolve(list(key));
  await pending;
  assert.equal(inventory.credentials[0].access_ring, updated.access_ring);
});

test("a session change invalidates confirmation while the inventory is loading", async () => {
  const fresh = Promise.withResolvers();
  const { session, feedback, inventory, change } = fixture(fresh.promise);
  const saving = change();
  await Promise.resolve();
  session.invalidate();
  fresh.resolve(list(updated));
  await saving;
  assert.equal(inventory.credentials.length, 0);
  assert.equal(session.busy, false);
  assert.equal(feedback.mutationNotice, "");
  assert.ok(feedback.message);
});
