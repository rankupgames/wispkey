import assert from "node:assert/strict";
import { test } from "node:test";
import { automaticSyncView } from "../src/automatic-sync.js";

const status = {
  enabled: true, project: "test", partition: "service", state: "acknowledged",
  acknowledged_revision: "12345678-1234-1234-1234-123456789abc", last_acknowledged_at: "2026-11-05T12:00:00Z",
};

test("automatic sync distinguishes a local receipt from a fresh matching peer", () => {
  assert.equal(automaticSyncView({ state: "disabled" }), null);
  const local = automaticSyncView(status);
  assert.match(local.label, /Waiting/);
  assert.match(local.receipt, /12345678/);
  assert.equal(local.scope, "test / service");
  assert.equal(local.canStop, true);
  assert.match(automaticSyncView({ ...status, peer_fresh: true }).label, /Both devices/);
  assert.equal(automaticSyncView({ ...status, acknowledged_revision: "invalid" }).receipt, "");
});

test("automatic sync exposes fixed states and hides scope when locked", () => {
  const labels = new Set();
  for (const state of ["prepared", "pending", "offline", "locked", "conflict", "stale_policy", "revoked", "reconciliation_required"]) {
    const view = automaticSyncView({ ...status, state, error: "synthetic-provider-detail" });
    assert.ok(!JSON.stringify(view).includes("synthetic-provider-detail"));
    assert.ok(!labels.has(view.label));
    labels.add(view.label);
  }
  const locked = automaticSyncView({ ...status, state: "locked" });
  assert.equal(locked.scope + locked.revision + locked.receipt, "");
  assert.equal(locked.canStop, false);
  assert.match(automaticSyncView({ state: "conflict", peer_conflict: true }).label, /other device/);
});

test("a prepared partition can be cancelled before polling starts", () => {
  const prepared = automaticSyncView({ state: "prepared", enabled: false, project: "test", partition: "service" });
  assert.equal(prepared.scope, "test / service");
  assert.equal(prepared.canCancel, true);
  assert.equal(prepared.canStop, false);
  for (const state of ["locked", "stale_policy", "revoked"]) {
    assert.equal(automaticSyncView({ state, enabled: false }).canCancel, false);
  }
});
