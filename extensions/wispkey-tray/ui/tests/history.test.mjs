import assert from "node:assert/strict";
import { test } from "node:test";
import { createSession, loadController } from "./controllers.mjs";

const { createInventory } = await loadController("inventory");
const key = { project: "build", name: "deploy", partition: "stage" };
const removed = { ...key, item_id: "item", review: "review", trashed: true, can_restore: true, revisions: [
  { id: "current", position: 2, action: "trash", recorded_at: "2026-01-02T00:00:00Z" },
  { id: "old", position: 1, action: "edit", recorded_at: "2026-01-01T00:00:00Z" },
] };
const listed = (item) => ({ ok: true, result: { items: [item] } });

function fixture(result) {
  const calls = [];
  const feedback = {};
  const request = async (method, params) => {
    calls.push({ method, params });
    if (method === "list_credentials") return { ok: true, result: { credentials: [] } };
    if (method === "history_list" || method === "history_trash") return result;
    return { ok: true, result: { ok: true } };
  };
  const session = createSession({ request, cancelPending() {} });
  const inventory = createInventory({ session, request, feedback, isUnlocked: () => true, fail: assert.fail });
  inventory.project = key.project;
  return { calls, session, inventory, feedback };
}

test("trash restores only the reviewed head and purge never sends a revision", async () => {
  for (const purge of [true, false]) {
    const { calls, inventory, feedback } = fixture(listed(removed));
    await inventory.openHistory();
    const item = inventory.history.items[0];
    await inventory.applyHistory(item, item.revisions[1]);
    assert.equal(calls.length, 1);
    await inventory.applyHistory(item, purge ? null : item.revisions[0]);
    assert.deepEqual(calls[1], {
      method: purge ? "history_purge" : "history_restore",
      params: { project: "build", item: "item", review: "review", destination_confirmed: true,
        ...(purge ? {} : { revision: "current" }) },
    });
    assert.equal(calls[2].method, "list_credentials");
    assert.equal(inventory.history, null);
    assert.ok(feedback.mutationNotice);
    await inventory.applyHistory(item, null);
    assert.equal(calls.length, 3);
  }
});

test("a project change, lock or dismissal discards late history", async () => {
  for (const cancel of ["project", "lock", "dismiss"]) {
    const pending = Promise.withResolvers();
    const { inventory, session } = fixture(pending.promise);
    const reading = inventory.openHistory();
    if (cancel === "lock") session.invalidate();
    else if (cancel === "project") inventory.project = "other";
    else inventory.dismissReview();
    pending.resolve(listed(removed));
    await reading;
    assert.equal(inventory.history, null);
  }
});

test("history checks the source scope and clears private selections", async () => {
  const { inventory, calls, feedback } = fixture(listed({ ...removed, trashed: false }));
  inventory.project = "other";
  await inventory.openHistory(key);
  assert.deepEqual(calls[0], { method: "history_list", params: { name: "deploy", project: "build" } });
  assert.equal(inventory.history.items.length, 1);
  inventory.clearPrivate();
  assert.equal(inventory.history, null);
  await inventory.openHistory({ ...key, project: "other" });
  assert.ok(feedback.message);
  assert.equal(inventory.history, null);
});
