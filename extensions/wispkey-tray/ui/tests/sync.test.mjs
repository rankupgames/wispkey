import { test } from "node:test";
import assert from "node:assert/strict";
import { loadRenderer } from "./controllers.mjs";

const renderSettings = await loadRenderer("Settings");
const revision = "fbd9658f-dc2a-4a8d-b374-398ccc21afbb";
function settings(background, unlocked = true, state = "signed_in") {
  const props = {
    vault: { initialized: true }, unlocked, busy: false, saving: false,
    settings: { cloud_sync: { state, background }, platform: "linux" },
  };
  return renderSettings(props);
}
const row = state => ({
  state: "enabled",
  partitions: [{ partition: "work", state, acknowledged_revision: revision, extra: "hidden-marker" }],
});

test("scheduled partitions keep paired sync controls and trusted devices available", () => {
  const html = renderSettings({
    vault: { initialized: true }, unlocked: true, busy: false, saving: false,
    settings: {
      platform: "linux", trusted_devices: true,
      cloud_sync: {
        state: "signed_in", background: row("pending"),
        automatic: { state: "prepared", enabled: false, project: "test", partition: "other" },
      },
    },
  });
  assert.match(html, /Manage trusted devices/);
  assert.match(html, /Cancel setup for automatic sync/);
  assert.match(html, /Pending changes/);
  assert.match(html, /test \/ other/);
  assert.doesNotMatch(html, /only when you start it/);
});

test("manual settings stay manual, locked settings withhold partition metadata", () => {
  assert.match(settings(undefined), /Sync runs only when you start it/);
  const locked = settings(row("pending"), false);
  assert.match(locked, /Sync pauses while locked/);
  for (const html of [locked, settings(row("pending"), true, "signed_out")]) {
    assert.doesNotMatch(html, /fbd9658f|hidden-marker|Pending changes/);
  }
});

test("show the last confirmed revision independently from the next transfer", () => {
  for (const [state, label] of Object.entries({
    pending: "Pending changes", acknowledged: "Confirmed", offline: "Offline",
    conflict: "Resolve conflict", stale_policy: "Review access", reconciliation_required: "Upload unconfirmed",
  })) {
    const html = settings(row(state));
    assert.ok(html.includes(label) && html.includes(revision) && html.includes("Last confirmed"));
    assert.doesNotMatch(html, /only when you start it|hidden-marker/);
  }
  const stale = settings(row("unknown"));
  assert.match(stale, /Status unavailable/);
  assert.doesNotMatch(stale, />Confirmed</);
});
