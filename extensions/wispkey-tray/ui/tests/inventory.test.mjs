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
